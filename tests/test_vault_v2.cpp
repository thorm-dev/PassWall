#include "core/vault_v2.hpp"
#include "services/vault_v2_session.hpp"
#include "storage/sqlite_connection_config.hpp"
#include "storage/vault_v2_content.hpp"
#include <sqlite3.h>
#include <gtest/gtest.h>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <algorithm>
#include <cstring>
#include <utility>
#include <memory>
#include <string>
#include <vector>
#include <cerrno>

namespace {
using namespace passwall::core;
namespace v2 = passwall::core::v2;
using passwall::models::Credential;
using Byte = unsigned char;
using Bytes = std::vector<Byte>;
constexpr auto Ok = CryptoError::None;

Bytes decodeHex(const QByteArray& text) {
    const auto decoded=QByteArray::fromHex(text);
    EXPECT_EQ(decoded.toHex(),text);
    const auto p=reinterpret_cast<const Byte*>(decoded.constData());
    return {p,p+decoded.size()};
}
Bytes hex(const QJsonValue& value) {
    EXPECT_TRUE(value.isString());
    return decodeHex(value.toString().toLatin1());
}
Bytes hex(const QJsonObject& o,const char* key) { return hex(o.value(QLatin1String(key))); }
template<std::size_t N> std::array<Byte,N> fixed(const QJsonObject& o,const char* key) {
    const auto data=hex(o,key); std::array<Byte,N> out{};
    EXPECT_EQ(data.size(),N);
    if (data.size()==N) std::copy(data.begin(),data.end(),out.begin());
    return out;
}
template<class R> Bytes copyBytes(const R& range) { return {range.begin(),range.end()}; }
SecureBuffer locked(const Bytes& data) {
    SecureBuffer buffer(data.size());
    if (!data.empty()) std::copy(data.begin(),data.end(),buffer.data());
    EXPECT_TRUE(buffer.seal()); return buffer;
}
void expectKey(const SecureBuffer& key,const Bytes& expected) {
    ASSERT_TRUE(key.sealed()); ASSERT_EQ(key.size(),expected.size());
    auto loan=key.readAccess(); ASSERT_TRUE(loan);
    EXPECT_EQ(sodium_memcmp(loan.bytes().data(),expected.data(),expected.size()),0);
    EXPECT_TRUE(loan.finish()); EXPECT_TRUE(key.sealed());
}
struct Record {
    passwall::models::EntryId id{};
    std::uint32_t version=2;
    EncryptedData data;
    v2::EntryView view() const { return {id,version,data.nonce,data.ciphertext}; }
};

class VaultV2Test : public testing::Test {
protected:
    QJsonObject inputs,derived,entries,states;
    QJsonArray boundaries;
    void SetUp() override {
        ASSERT_TRUE(CryptoEngine::initialize());
        QFile file(QString::fromUtf8(PASSWALL_V2_VECTORS_PATH));
        ASSERT_TRUE(file.open(QIODevice::ReadOnly));
        QJsonParseError err;
        const auto json=QJsonDocument::fromJson(file.readAll(),&err);
        ASSERT_EQ(err.error,QJsonParseError::NoError); ASSERT_TRUE(json.isObject());
        const auto o=json.object();
        ASSERT_EQ(o.value(QStringLiteral("format_version")).toInt(),2);
        inputs=o.value(QStringLiteral("inputs")).toObject(); derived=o.value(QStringLiteral("derived")).toObject();
        entries=o.value(QStringLiteral("entries")).toObject(); states=o.value(QStringLiteral("states")).toObject();
        boundaries=o.value(QStringLiteral("padding_size_boundaries")).toArray();
        ASSERT_FALSE(inputs.isEmpty()); ASSERT_FALSE(derived.isEmpty());
        ASSERT_EQ(entries.size(),2); ASSERT_EQ(states.size(),4); ASSERT_EQ(boundaries.size(),20);
    }
    v2::Metadata metadata(const char* name="empty_initial") const {
        v2::Metadata m;
        m.vaultId=fixed<16>(inputs,"vault_id"); m.salt=fixed<16>(inputs,"salt");
        m.stateId=fixed<32>(states.value(QLatin1String(name)).toObject(),"state_id");
        m.operations=inputs.value(QStringLiteral("operations")).toInt(); m.memoryBytes=inputs.value(QStringLiteral("memory_bytes")).toInt();
        m.wrapNonce=fixed<24>(inputs,"wrap_nonce"); m.wrappedDek=fixed<48>(derived,"wrapped_dek"); return m;
    }
    SecureBuffer root() const { return locked(hex(inputs,"dek")); }
    v2::EntryKey encryptionKey() const {
        auto dek=root(); v2::EntryKey key;
        EXPECT_EQ(v2::deriveEntryKey(dek,key),Ok); EXPECT_TRUE(key.usable()); return key;
    }
    SecureBuffer rawEncryptionKey() const { return locked(hex(derived,"kenc")); }
    v2::PublicKey publicKey() const { return fixed<32>(derived,"ed25519_public_key"); }
    v2::Proofs proofs(const char* name) const {
        const auto s=states.value(QLatin1String(name)).toObject();
        return {fixed<32>(s,"global_mac"),fixed<64>(s,"signature")};
    }
    Record record(const char* name) const {
        const auto e=entries.value(QLatin1String(name)).toObject();
        return {fixed<16>(e,"entry_id"),static_cast<std::uint32_t>(e.value(QStringLiteral("entry_version")).toInt()),
                {fixed<24>(e,"nonce"),hex(e,"ciphertext_and_tag")}};
    }
    Credential credential(const char* name) const {
        const auto e=entries.value(QLatin1String(name)).toObject();
        const auto values=e.value(QStringLiteral("fields_utf8")).toArray();
        EXPECT_EQ(values.size(),5); std::array<Bytes,5> fields;
        std::array<std::string_view,5> views{};
        if (values.size()==5) for (int i=0;i<5;++i) {
            fields[i]=hex(values.at(i));
            if (!fields[i].empty()) views[i]={reinterpret_cast<const char*>(fields[i].data()),fields[i].size()};
        }
        Credential c; c.assignFields(views); c.id=fixed<16>(e,"entry_id"); c.version=2; return c;
    }
    void checkProof(const char* name,const std::vector<Record>& ordered) {
        SCOPED_TRACE(name);
        const auto m=metadata(name); const auto expected=proofs(name);
        const auto s=states.value(QLatin1String(name)).toObject();
        const auto header=v2::encodeHeader(m); ASSERT_TRUE(header);
        EXPECT_EQ(copyBytes(*header),hex(s,"canonical_header"));
        Bytes canonical=copyBytes(*header);
        auto dek=root(); v2::ContentProof create,verify,publicOnly;
        ASSERT_EQ(create.beginCreate(m,dek),Ok); ASSERT_EQ(verify.beginVerify(m,dek),Ok);
        ASSERT_EQ(publicOnly.beginPublicVerify(m,publicKey()),Ok);
        for (const auto& r:ordered) {
            const auto view=r.view(); const auto h=v2::encodeEntryHeader(view); ASSERT_TRUE(h);
            canonical.insert(canonical.end(),h->begin(),h->end());
            canonical.insert(canonical.end(),r.data.ciphertext.begin(),r.data.ciphertext.end());
            ASSERT_EQ(create.append(view),Ok); ASSERT_EQ(verify.append(view),Ok);
            ASSERT_EQ(publicOnly.append(view),Ok);
        }
        const auto end=v2::encodeEnd(ordered.size()); canonical.insert(canonical.end(),end.begin(),end.end());
        EXPECT_EQ(canonical,hex(s,"canonical_content"));
        EXPECT_EQ(canonical.size(),static_cast<std::size_t>(s.value(QStringLiteral("canonical_size")).toInt()));
        v2::Proofs actual; ASSERT_EQ(create.finishCreate(actual),Ok);
        EXPECT_EQ(actual.mac,expected.mac); EXPECT_EQ(actual.signature,expected.signature);
        v2::PublicKey admitted{}; ASSERT_EQ(verify.finishVerify(expected,admitted),Ok); EXPECT_EQ(admitted,publicKey());
        EXPECT_EQ(publicOnly.finishPublicVerify(expected),Ok); EXPECT_TRUE(dek.sealed());
    }
};

// RFC 8032 §7.3, TEST abc (Ed25519ph, not pure Ed25519).
TEST(VaultV2PrimitiveTest, Rfc8032Ed25519ph) {
    ASSERT_TRUE(CryptoEngine::initialize());
    const auto seed=decodeHex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
    const auto expectedPub=decodeHex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    const auto expectedSignature=decodeHex(
        "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41"
        "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406");
    ASSERT_EQ(seed.size(),32u); ASSERT_EQ(expectedPub.size(),32u); ASSERT_EQ(expectedSignature.size(),64u);
    auto protectedSeed=locked(seed); SecureBuffer secret(64); ASSERT_TRUE(secret.seal());
    v2::PublicKey pub{}; v2::Signature sig{};
    {
        auto raw=protectedSeed.readAccess(); auto sk=secret.writeAccess(); ASSERT_TRUE(raw); ASSERT_TRUE(sk);
        ASSERT_EQ(crypto_sign_ed25519_seed_keypair(pub.data(),sk.bytes().data(),raw.bytes().data()),0);
        EXPECT_TRUE(sk.finish()); EXPECT_TRUE(raw.finish());
    }
    EXPECT_EQ(copyBytes(pub),expectedPub);
    crypto_sign_ed25519ph_state state{}; const std::array<Byte,3> msg{'a','b','c'};
    ASSERT_EQ(crypto_sign_ed25519ph_init(&state),0);
    ASSERT_EQ(crypto_sign_ed25519ph_update(&state,msg.data(),1),0);
    ASSERT_EQ(crypto_sign_ed25519ph_update(&state,msg.data()+1,2),0);
    auto sk=secret.readAccess(); ASSERT_TRUE(sk);
    ASSERT_EQ(crypto_sign_ed25519ph_final_create(&state,sig.data(),nullptr,sk.bytes().data()),0);
    EXPECT_TRUE(sk.finish()); EXPECT_EQ(copyBytes(sig),expectedSignature);
}
// draft-irtf-cfrg-xchacha-03 Appendix A.3.1 (expired Internet-Draft).
TEST(VaultV2PrimitiveTest, XChaCha20Poly1305DraftVector) {
    const auto key=decodeHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const auto nonce=decodeHex("404142434445464748494a4b4c4d4e4f5051525354555657");
    const auto aad=decodeHex("50515253c0c1c2c3c4c5c6c7");
    const auto expected=decodeHex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
        "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
        "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e");
    EncryptedData encrypted;
    ASSERT_EQ(nonce.size(),encrypted.nonce.size()); std::copy(nonce.begin(),nonce.end(),encrypted.nonce.begin());
    encrypted.ciphertext=decodeHex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e"
        "c0875924c1c7987947deafd8780acf49");
    auto raw=locked(key); auto access=raw.readAccess(); ASSERT_TRUE(access); SecureBuffer plain(0);
    ASSERT_EQ(CryptoEngine::decrypt(encrypted,aad,access.bytes(),plain),Ok);
    EXPECT_TRUE(access.finish()); ASSERT_EQ(plain.size(),expected.size());
    EXPECT_EQ(sodium_memcmp(plain.data(),expected.data(),expected.size()),0);
}
TEST_F(VaultV2Test, KdfAndPublicKeyMatchIndependentVectors) {
    auto dek=root(); SecureBuffer key(0);
    for (const auto& [id, name]:std::array<std::pair<v2::Subkey,const char*>,3>{{
            {v2::Subkey::EntryEncryption,"kenc"},{v2::Subkey::ContentMac,"kmac"},{v2::Subkey::SigningSeed,"ed25519_seed"}}}) {
        ASSERT_EQ(v2::deriveSubkey(dek,id,key),Ok); expectKey(key,hex(derived,name));
    }
    EXPECT_EQ(v2::deriveSubkey(dek,static_cast<v2::Subkey>(4),key),CryptoError::InvalidInput);
    EXPECT_TRUE(key.empty()); EXPECT_EQ(v2::deriveSubkey(dek,v2::Subkey::ContentMac,dek),CryptoError::InvalidInput);
    expectKey(dek,hex(inputs,"dek"));
    v2::PublicKey pub{}; ASSERT_EQ(v2::derivePublicKey(dek,pub),Ok); EXPECT_EQ(pub,publicKey());
}
TEST_F(VaultV2Test, Argon2idAndEnvelopeMatchIndependentVectors) {
    const auto m=metadata(); EXPECT_EQ(copyBytes(v2::wrapAad(m.vaultId)),hex(derived,"wrap_aad"));
    auto master=locked(hex(inputs,"master_utf8")); SecureBuffer kek(0),dek(0);
    auto access=master.readAccess(); ASSERT_TRUE(access);
    ASSERT_EQ(v2::deriveWrappingKey(access.bytes(),m,kek),Ok); expectKey(kek,hex(derived,"kek"));
    ASSERT_EQ(v2::unlockEnvelope(access.bytes(),m,dek),Ok); expectKey(dek,hex(inputs,"dek"));
    EXPECT_TRUE(access.finish());
}
TEST_F(VaultV2Test, EnvelopeCreationUsesFreshRandomValuesAndRejectsTampering) {
    auto master=locked(hex(inputs,"master_utf8")); auto access=master.readAccess(); ASSERT_TRUE(access);
    v2::Metadata a,b; SecureBuffer first(0),second(0),unlocked(0);
    ASSERT_EQ(v2::createEnvelope(access.bytes(),a,first),Ok);
    ASSERT_EQ(v2::createEnvelope(access.bytes(),b,second),Ok);
    EXPECT_NE(a.vaultId,b.vaultId); EXPECT_NE(a.stateId,b.stateId); EXPECT_NE(a.salt,b.salt); EXPECT_NE(a.wrapNonce,b.wrapNonce);
    EXPECT_EQ(a.formatVersion,2u); EXPECT_EQ(a.operations,3u); EXPECT_EQ(a.memoryBytes,268435456u);
    ASSERT_EQ(v2::unlockEnvelope(access.bytes(),a,unlocked),Ok);
    auto x=first.readAccess(); auto y=unlocked.readAccess(); ASSERT_TRUE(x); ASSERT_TRUE(y);
    EXPECT_EQ(sodium_memcmp(x.bytes().data(),y.bytes().data(),KeySize),0);
    EXPECT_TRUE(x.finish()); EXPECT_TRUE(y.finish());
    a.wrappedDek[0]^=1; EXPECT_EQ(v2::unlockEnvelope(access.bytes(),a,unlocked),CryptoError::AuthenticationFailed);
    EXPECT_TRUE(unlocked.empty()); EXPECT_TRUE(access.finish());
}
TEST_F(VaultV2Test, EnvelopeRejectsUnboundedParametersBeforeDerivation) {
    auto m=metadata(); auto master=locked(hex(inputs,"master_utf8")); auto access=master.readAccess(); ASSERT_TRUE(access);
    SecureBuffer output(0);
    for (auto ops:{0ull,2ull,5ull,~0ull}) {
        m.operations=ops; EXPECT_EQ(v2::deriveWrappingKey(access.bytes(),m,output),CryptoError::InvalidInput);
        EXPECT_TRUE(output.empty()); EXPECT_FALSE(v2::encodeHeader(m));
    }
    m=metadata(); m.memoryBytes=536870913;
    EXPECT_EQ(v2::unlockEnvelope(access.bytes(),m,output),CryptoError::InvalidInput);
    m=metadata(); m.formatVersion=1;
    EXPECT_EQ(v2::unlockEnvelope(access.bytes(),m,output),CryptoError::InvalidInput);
    EXPECT_TRUE(access.finish());
}
TEST_F(VaultV2Test, Pwc2AndAeadMatchIndependentVectors) {
    const auto m=metadata(); auto key=encryptionKey();
    for (const auto* name:{"A","B"}) {
        SCOPED_TRACE(name); auto c=credential(name); const auto e=entries.value(QLatin1String(name)).toObject(); auto r=record(name);
        EXPECT_EQ(copyBytes(v2::entryAad(m.vaultId,r.id)),hex(e,"aad"));
        SecureBuffer plain(0); ASSERT_EQ(v2::serialize(c,plain),Ok);
        const auto expected=hex(e,"padded_plaintext"); ASSERT_EQ(plain.size(),expected.size());
        EXPECT_EQ(sodium_memcmp(plain.data(),expected.data(),expected.size()),0);
        const auto logical=hex(e,"pwc2"); ASSERT_LE(logical.size(),plain.size());
        EXPECT_EQ(sodium_memcmp(plain.data(),logical.data(),logical.size()),0);
        // Exact reference ciphertext is authenticated by the production decryptor.
        Credential decoded; ASSERT_EQ(v2::decryptEntry(key,m.vaultId,r.id,r.version,r.data,decoded),Ok);
        EXPECT_EQ(decoded.views(),c.views()); EXPECT_EQ(decoded.id,r.id); EXPECT_EQ(decoded.version,2u);
        // Serialization is adopted in-place: no second plaintext allocation.
        const auto title=reinterpret_cast<const char*>(plain.data()+24);
        ASSERT_EQ(v2::deserialize(std::move(plain),r.id,decoded),Ok);
        EXPECT_EQ(static_cast<const void*>(static_cast<const Credential&>(decoded).title.data()),static_cast<const void*>(title)); EXPECT_TRUE(plain.empty());
        EncryptedData first,second;
        ASSERT_EQ(v2::encryptEntry(key,m.vaultId,r.id,c,first),Ok);
        ASSERT_EQ(v2::encryptEntry(key,m.vaultId,r.id,c,second),Ok);
        EXPECT_NE(first.nonce,second.nonce); EXPECT_EQ(first.ciphertext.size(),expected.size()+16);
        ASSERT_EQ(v2::decryptEntry(key,m.vaultId,r.id,2,first,decoded),Ok); EXPECT_EQ(decoded.views(),c.views());
        // Independently compare production encryption using its generated nonce.
        auto raw=rawEncryptionKey(); auto loan=raw.readAccess(); ASSERT_TRUE(loan); Bytes independently(expected.size()+16); unsigned long long length=0;
        const auto aad=v2::entryAad(m.vaultId,r.id);
        ASSERT_EQ(crypto_aead_xchacha20poly1305_ietf_encrypt(independently.data(),&length,expected.data(),expected.size(),
            aad.data(),aad.size(),nullptr,first.nonce.data(),loan.bytes().data()),0);
        EXPECT_EQ(length,independently.size()); EXPECT_EQ(first.ciphertext,independently); EXPECT_TRUE(loan.finish());
    }
}
TEST_F(VaultV2Test, AllPaddingBoundariesAndMaximumUnicodeRecord) {
    for (const auto& v:boundaries) {
        const auto b=v.toObject(); const auto logical=b.value(QStringLiteral("logical_size")).toInt();
        const auto size=v2::paddedSize(logical); ASSERT_TRUE(size);
        EXPECT_EQ(*size,static_cast<std::size_t>(b.value(QStringLiteral("padded_size")).toInt()));
        EXPECT_TRUE(v2::validCiphertextSize(b.value(QStringLiteral("ciphertext_size")).toInt()));
        if (logical!=27) EXPECT_FALSE(v2::validCiphertextSize(*size+17));
    }
    for (auto n:{0u,26u,14561u,16384u,~0u}) EXPECT_FALSE(v2::paddedSize(n));
    // Exercise every boundary with real fields where representable, not just arithmetic.
    for (const auto& v:boundaries) {
        const auto b=v.toObject(); const auto logical=static_cast<std::size_t>(b.value(QStringLiteral("logical_size")).toInt());
        std::array<std::string,5> fields{"t","","u","p",""}; std::size_t remaining=logical-27;
        for (std::size_t i=0;i<fields.size();++i) {
            const auto limit=passwall::models::credential_limits::FieldCharacters[i];
            const auto free=limit-fields[i].size();
            const auto n=std::min(free,remaining); fields[i].append(n,'x'); remaining-=n;
        }
        // Use longer UTF-8 scalar values to reach the upper buckets, including exact maximum.
        for (auto& f:fields) for (std::size_t i=0;i<f.size() && remaining;) {
            const auto extra=std::min<std::size_t>(remaining,3);
            const std::string replacement=extra==1?"\xc3\xa9":extra==2?"\xe2\x98\x83":"\xf0\x9f\x98\x80";
            f.replace(i,1,replacement); i+=replacement.size(); remaining-=extra;
        }
        ASSERT_EQ(remaining,0u);
        Credential c; c.assignFields({fields[0],fields[1],fields[2],fields[3],fields[4]});
        SecureBuffer plain(0); ASSERT_EQ(v2::serialize(c,plain),Ok);
        EXPECT_EQ(plain.size(),static_cast<std::size_t>(b.value(QStringLiteral("padded_size")).toInt()));
        Credential decoded; ASSERT_EQ(v2::deserialize(std::move(plain),{},decoded),Ok);
        EXPECT_EQ(decoded.views(),c.views());
    }
}
TEST_F(VaultV2Test, MalformedAuthenticatedPlaintextNeverExposesFields) {
    const auto base=hex(entries.value(QStringLiteral("A")).toObject(),"padded_plaintext");
    const auto logical=hex(entries.value(QStringLiteral("A")).toObject(),"pwc2").size();
    const auto m=metadata(); const auto r=record("A"); auto key=encryptionKey();
    for (int variant=0;variant<7;++variant) {
        auto altered=base;
        switch (variant) {
        case 0: altered[3]='1'; break;
        case 1: std::fill_n(altered.begin()+4,4,0xff); break;
        case 2: altered[24]=0xff; break;
        case 3: altered[logical]=1; break;
        case 4: altered.resize(512,0); break;
        case 5: std::fill_n(altered.begin()+24,5,' '); break; // Café is five UTF-8 bytes
        case 6: altered.resize(255); break;
        }
        // Sign the malformed bytes with the real AEAD, so cases with legal
        // ciphertext sizes pass the tag check before the parser rejects them.
        EncryptedData encrypted; auto raw=rawEncryptionKey(); auto loan=raw.readAccess(); ASSERT_TRUE(loan);
        ASSERT_EQ(CryptoEngine::encrypt(altered,v2::entryAad(m.vaultId,r.id),loan.bytes(),encrypted),Ok);
        EXPECT_TRUE(loan.finish()); Credential output=credential("B");
        EXPECT_EQ(v2::decryptEntry(key,m.vaultId,r.id,2,encrypted,output),CryptoError::InvalidInput);
        EXPECT_TRUE(output.title.empty()); EXPECT_TRUE(output.password.empty()); EXPECT_EQ(output.version,0u);
    }
}
TEST_F(VaultV2Test, PackedFieldsV1ExactSizeContractAndV2PaddingRemainDistinct) {
    auto c=credential("A"); SecureBuffer plain(0); ASSERT_EQ(v2::serialize(c,plain),Ok);
    const auto e=entries.value(QStringLiteral("A")).toObject();
    const auto values=e.value(QStringLiteral("field_lengths")).toArray();
    ASSERT_EQ(values.size(),5); std::array<std::uint32_t,5> lengths{};
    for (int i=0;i<5;++i) lengths[i]=values.at(i).toInt();
    const auto logical=static_cast<std::size_t>(e.value(QStringLiteral("logical_size")).toInt());
    Credential out;
    EXPECT_THROW(out.adoptPlaintext(std::move(plain),24,lengths),std::invalid_argument);
    ASSERT_LT(logical,plain.size()); plain.data()[logical]=1;
    EXPECT_THROW(out.adoptPaddedPlaintext(std::move(plain),24,lengths,logical),std::invalid_argument);
    EXPECT_TRUE(out.password.empty());
    plain.data()[logical]=0;
    ASSERT_NO_THROW(out.adoptPaddedPlaintext(std::move(plain),24,lengths,logical));
    EXPECT_EQ(out.views(),c.views()); EXPECT_TRUE(plain.empty());
}
TEST_F(VaultV2Test, SerializerPreservesBusinessRulesWithoutTruncationOrNormalization) {
    auto c=credential("A"); SecureBuffer plain(0);
    c.title="\xc2\xa0\xe3\x80\x80"; EXPECT_EQ(v2::serialize(c,plain),CryptoError::InvalidInput); EXPECT_TRUE(plain.empty());
    c.title="title"; c.username=""; EXPECT_EQ(v2::serialize(c,plain),CryptoError::InvalidInput);
    c.username="user"; c.password=""; EXPECT_EQ(v2::serialize(c,plain),CryptoError::InvalidInput);
    c.password=" "; c.title.assign(51,'a'); EXPECT_EQ(v2::serialize(c,plain),CryptoError::InvalidInput);
    c.title="title"; c.notes="\xff"; EXPECT_EQ(v2::serialize(c,plain),CryptoError::InvalidInput);
    c.notes=""; ASSERT_EQ(v2::serialize(c,plain),Ok);
    Credential out; ASSERT_EQ(v2::deserialize(std::move(plain),{},out),Ok); EXPECT_EQ(out.views(),c.views());
}
TEST_F(VaultV2Test, EntryAuthenticationBindsIdFamilyVersionAndTag) {
    auto key=encryptionKey(); auto m=metadata(); auto r=record("A"); Credential output=credential("B");
    auto wrongId=r.id; wrongId[0]^=1;
    EXPECT_EQ(v2::decryptEntry(key,m.vaultId,wrongId,2,r.data,output),CryptoError::AuthenticationFailed);
    EXPECT_TRUE(output.password.empty()); m.vaultId[0]^=1;
    EXPECT_EQ(v2::decryptEntry(key,m.vaultId,r.id,2,r.data,output),CryptoError::AuthenticationFailed);
    m=metadata(); EXPECT_EQ(v2::decryptEntry(key,m.vaultId,r.id,1,r.data,output),CryptoError::InvalidInput);
    r.data.ciphertext.back()^=1;
    EXPECT_EQ(v2::decryptEntry(key,m.vaultId,r.id,2,r.data,output),CryptoError::AuthenticationFailed);
    r.data.ciphertext.resize(16401);
    EXPECT_EQ(v2::decryptEntry(key,m.vaultId,r.id,2,r.data,output),CryptoError::InvalidInput);
}
TEST_F(VaultV2Test, FourCanonicalStatesAndBothProofsMatchIndependentVectors) {
    checkProof("empty_initial",{}); checkProof("one_entry",{record("A")});
    checkProof("two_entries",{record("B"),record("A")}); checkProof("empty_again",{});
    EXPECT_NE(proofs("empty_initial").mac,proofs("empty_again").mac);
    EXPECT_NE(proofs("empty_initial").signature,proofs("empty_again").signature);
}
TEST_F(VaultV2Test, CanonicalStreamRejectsDuplicateDescendingAndMalformedEntries) {
    const auto m=metadata("two_entries"); auto dek=root(); auto a=record("A"),b=record("B");
    for (bool duplicate:{false,true}) {
        v2::ContentProof proof; ASSERT_EQ(proof.beginCreate(m,dek),Ok); ASSERT_EQ(proof.append(a.view()),Ok);
        EXPECT_EQ(proof.append(duplicate?a.view():b.view()),CryptoError::InvalidInput);
        v2::Proofs output=proofs("two_entries"); EXPECT_EQ(proof.finishCreate(output),CryptoError::InvalidInput);
        EXPECT_EQ(output.mac,v2::Mac{}); EXPECT_EQ(output.signature,v2::Signature{});
    }
    b.version=1; EXPECT_FALSE(v2::encodeEntryHeader(b.view())); b.version=2;
    b.data.ciphertext.resize(273); EXPECT_FALSE(v2::encodeEntryHeader(b.view()));
}
TEST_F(VaultV2Test, BothProofsRejectLogicalAlterationsAndWrongPublicAnchor) {
    const auto original=metadata("two_entries"); const auto expected=proofs("two_entries"); auto dek=root();
    for (int variant=0;variant<12;++variant) {
        SCOPED_TRACE(variant); auto m=original; auto p=expected; auto a=record("A"),b=record("B"); auto pub=publicKey();
        switch (variant) {
        case 0: m.vaultId[0]^=1; break;
        case 1: m.stateId[0]^=1; break;
        case 2: m.salt[0]^=1; break;
        case 3: ++m.operations; break;
        case 4: ++m.memoryBytes; break;
        case 5: m.wrapNonce[0]^=1; break;
        case 6: m.wrappedDek[0]^=1; break;
        case 7: a.data.nonce[0]^=1; break;
        case 8: b.data.ciphertext[0]^=1; break;
        case 9: p.mac[0]^=1; break;
        case 10: p.signature[0]^=1; break;
        case 11: pub[0]^=1; break;
        }
        v2::ContentProof both,publicOnly;
        ASSERT_EQ(both.beginVerify(m,dek),Ok); ASSERT_EQ(publicOnly.beginPublicVerify(m,pub),Ok);
        ASSERT_EQ(both.append(b.view()),Ok); ASSERT_EQ(both.append(a.view()),Ok);
        ASSERT_EQ(publicOnly.append(b.view()),Ok); ASSERT_EQ(publicOnly.append(a.view()),Ok);
        v2::PublicKey output=publicKey();
        EXPECT_EQ(both.finishVerify(p,output),variant==11?Ok:CryptoError::AuthenticationFailed);
        if (variant!=11) EXPECT_EQ(output,v2::PublicKey{});
        EXPECT_EQ(publicOnly.finishPublicVerify(p),CryptoError::AuthenticationFailed);
    }
}
TEST_F(VaultV2Test, DeletionInsertionAndReplayedRecordCannotAuthenticate) {
    auto dek=root(); const auto a=record("A"),b=record("B"); auto altered=b; altered.data=record("A").data;
    for (const auto& rows:std::array<std::vector<Record>,4>{std::vector<Record>{}, {a}, {b,altered}, {b,a}}) {
        // Last case is an insertion into a previously one-entry state.
        const bool insert=rows.size()==2 && rows[0].id!=rows[1].id;
        v2::ContentProof proof; ASSERT_EQ(proof.beginVerify(metadata(insert?"one_entry":"two_entries"),dek),Ok);
        bool invalidOrder=false;
        for (const auto& r:rows) if (proof.append(r.view())!=Ok) { invalidOrder=true; break; }
        v2::PublicKey admitted{};
        EXPECT_EQ(proof.finishVerify(proofs(insert?"one_entry":"two_entries"),admitted),
                  invalidOrder?CryptoError::InvalidInput:CryptoError::AuthenticationFailed);
        EXPECT_EQ(admitted,v2::PublicKey{});
    }
    v2::ContentProof replay; ASSERT_EQ(replay.beginVerify(metadata("two_entries"),dek),Ok);
    ASSERT_EQ(replay.append(altered.view()),Ok); ASSERT_EQ(replay.append(a.view()),Ok);
    v2::PublicKey pub{}; EXPECT_EQ(replay.finishVerify(proofs("two_entries"),pub),CryptoError::AuthenticationFailed);
}
TEST_F(VaultV2Test, ValidSignatureOverIncorrectMacIsNotFullAuthentication) {
    auto dek=root(); auto p=proofs("empty_initial"); p.mac[0]^=1;
    auto secret=locked(hex(derived,"ed25519_libsodium_secret_key_layout")); auto loan=secret.readAccess(); ASSERT_TRUE(loan);
    const auto canonical=hex(states.value(QStringLiteral("empty_initial")).toObject(),"canonical_content");
    crypto_sign_ed25519ph_state state{}; ASSERT_EQ(crypto_sign_ed25519ph_init(&state),0);
    ASSERT_EQ(crypto_sign_ed25519ph_update(&state,reinterpret_cast<const Byte*>("PW-V2-SIGN"),10),0);
    ASSERT_EQ(crypto_sign_ed25519ph_update(&state,canonical.data(),canonical.size()),0);
    ASSERT_EQ(crypto_sign_ed25519ph_update(&state,p.mac.data(),p.mac.size()),0);
    ASSERT_EQ(crypto_sign_ed25519ph_final_create(&state,p.signature.data(),nullptr,loan.bytes().data()),0);
    EXPECT_TRUE(loan.finish());
    v2::ContentProof full,publicOnly; ASSERT_EQ(full.beginVerify(metadata(),dek),Ok);
    ASSERT_EQ(publicOnly.beginPublicVerify(metadata(),publicKey()),Ok);
    v2::PublicKey output{}; EXPECT_EQ(full.finishVerify(p,output),CryptoError::AuthenticationFailed);
    EXPECT_EQ(output,v2::PublicKey{}); EXPECT_EQ(publicOnly.finishPublicVerify(p),Ok);
}
TEST_F(VaultV2Test, WrongCompletionCannotDowngradeFullVerification) {
    auto dek=root(); v2::ContentProof proof;
    ASSERT_EQ(proof.beginVerify(metadata(),dek),Ok);
    EXPECT_EQ(proof.finishPublicVerify(proofs("empty_initial")),CryptoError::InvalidInput);
    v2::PublicKey output{}; EXPECT_EQ(proof.finishVerify(proofs("empty_initial"),output),CryptoError::InvalidInput);
    v2::ContentProof publicOnly; ASSERT_EQ(publicOnly.beginPublicVerify(metadata(),publicKey()),Ok);
    EXPECT_EQ(publicOnly.finishVerify(proofs("empty_initial"),output),CryptoError::InvalidInput);
}

#ifdef PASSWALL_V2_FAULT_INJECTION
// Faults are local to this test executable. No production hooks or secret
// copies: sodium_free observes the allocation only after SecureBuffer wiped it.
struct Faults {
    bool failAllocation=false,failLock=false,trackHash=false,trackSigningKey=false;
    int failNoaccessAfter=0;
    int failFsyncAfter=0;
    bool failAfterWriteCommit=false, failAfterReadCommit=false;
    void* tracked=nullptr; std::size_t size=0;
    bool wiped=false;
} faults;
struct ResetFaults { ~ResetFaults() { faults={}; } };
#endif
} // namespace

#ifdef PASSWALL_V2_FAULT_INJECTION
extern "C" void* __real_sodium_malloc(std::size_t);
extern "C" void __real_sodium_free(void*);
extern "C" int __real_sodium_mlock(void*,std::size_t);
extern "C" int __real_sodium_mprotect_noaccess(void*);
extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd) {
    if (faults.failFsyncAfter>0 && --faults.failFsyncAfter==0) { errno=EIO; return -1; }
    return __real_fsync(fd);
}
extern "C" int __real_sqlite3_exec(sqlite3*,const char*,int (*)(void*,int,char**,char**),void*,char**);
extern "C" int __wrap_sqlite3_exec(sqlite3* db,const char* sql,int (*callback)(void*,int,char**,char**),void* context,char** error) {
    const bool commit = sql && std::strcmp(sql,"COMMIT;")==0;
    const int state = commit ? sqlite3_txn_state(db,"main") : SQLITE_TXN_NONE;
    const int rc=__real_sqlite3_exec(db,sql,callback,context,error);
    if (rc==SQLITE_OK && commit) {
        if (state==SQLITE_TXN_WRITE && std::exchange(faults.failAfterWriteCommit,false)) return SQLITE_IOERR;
        if (state==SQLITE_TXN_READ && std::exchange(faults.failAfterReadCommit,false)) return SQLITE_IOERR;
    }
    return rc;
}
extern "C" void* __wrap_sodium_malloc(std::size_t size) {
    if (std::exchange(faults.failAllocation,false)) return nullptr;
    auto* p=__real_sodium_malloc(size);
    if ((faults.trackHash && size==sizeof(crypto_generichash_state)) ||
        (faults.trackSigningKey && size==crypto_sign_ed25519_SECRETKEYBYTES)) {
        faults.tracked=p; faults.size=size;
    }
    return p;
}
extern "C" void __wrap_sodium_free(void* p) {
    if (p && p==faults.tracked) {
        const auto* bytes=static_cast<const unsigned char*>(p);
        faults.wiped=std::all_of(bytes,bytes+faults.size,[](unsigned char b){return b==0;});
        faults.tracked=nullptr;
    }
    __real_sodium_free(p);
}
extern "C" int __wrap_sodium_mlock(void* p,std::size_t size) {
    if (std::exchange(faults.failLock,false)) return -1;
    return __real_sodium_mlock(p,size);
}
extern "C" int __wrap_sodium_mprotect_noaccess(void* p) {
    if (faults.failNoaccessAfter>0 && --faults.failNoaccessAfter==0) return -1;
    return __real_sodium_mprotect_noaccess(p);
}
namespace {
TEST_F(VaultV2Test, AllocationOrLockFailureDoesNotPublishOrRevokeHealthyRoot) {
    ResetFaults reset; auto dek=root(); SecureBuffer out(0);
    faults.failAllocation=true; EXPECT_EQ(v2::deriveSubkey(dek,v2::Subkey::ContentMac,out),CryptoError::AllocationFailed);
    EXPECT_TRUE(out.empty()); EXPECT_TRUE(dek.sealed());
    faults.failLock=true; EXPECT_EQ(v2::deriveSubkey(dek,v2::Subkey::ContentMac,out),CryptoError::MemoryProtectionFailed);
    EXPECT_TRUE(out.empty()); expectKey(dek,hex(inputs,"dek"));
}
TEST_F(VaultV2Test, FailedRootLoanClosurePreventsPublicationAndRevokesRoot) {
    ResetFaults reset; auto dek=root(); SecureBuffer out(0);
    // candidate seal, candidate loan closure, then root loan closure.
    faults.failNoaccessAfter=3;
    EXPECT_EQ(v2::deriveSubkey(dek,v2::Subkey::ContentMac,out),CryptoError::MemoryAccessProtectionFailed);
    EXPECT_TRUE(dek.empty()); EXPECT_TRUE(out.empty()); EXPECT_EQ(faults.failNoaccessAfter,0);
}
TEST_F(VaultV2Test, FailedHashStateLoanClosureWipesStateAndPoisonsProof) {
    ResetFaults reset; auto dek=root(); faults.trackHash=true;
    v2::ContentProof proof; ASSERT_EQ(proof.beginCreate(metadata("one_entry"),dek),Ok);
    ASSERT_NE(faults.tracked,nullptr);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(faults.tracked)%64,0u);
    faults.failNoaccessAfter=1; const auto a=record("A");
    EXPECT_EQ(proof.append(a.view()),CryptoError::MemoryAccessProtectionFailed);
    EXPECT_TRUE(faults.wiped); EXPECT_EQ(faults.tracked,nullptr); EXPECT_TRUE(dek.sealed());
    v2::Proofs out=proofs("one_entry"); EXPECT_EQ(proof.finishCreate(out),CryptoError::InvalidInput);
    EXPECT_EQ(out.mac,v2::Mac{}); EXPECT_EQ(out.signature,v2::Signature{});
}
TEST_F(VaultV2Test, FailedSigningLoanClosureWipesPrivateKeyAndPreventsProofPublication) {
    ResetFaults reset; auto dek=root(); faults.trackSigningKey=true;
    v2::ContentProof proof; ASSERT_EQ(proof.beginCreate(metadata(),dek),Ok);
    ASSERT_NE(faults.tracked,nullptr);
    // End marker update, hash finalization, then private signing key closure.
    faults.failNoaccessAfter=3;
    v2::Proofs out=proofs("empty_initial");
    EXPECT_EQ(proof.finishCreate(out),CryptoError::MemoryAccessProtectionFailed);
    EXPECT_TRUE(faults.wiped); EXPECT_EQ(faults.tracked,nullptr); EXPECT_TRUE(dek.sealed());
    EXPECT_EQ(out.mac,v2::Mac{}); EXPECT_EQ(out.signature,v2::Signature{});
}
TEST_F(VaultV2Test, PublicOnlyProofDoesNotAllocateSecretMemory) {
    ResetFaults reset; faults.failAllocation=true;
    v2::ContentProof proof;
    ASSERT_EQ(proof.beginPublicVerify(metadata("one_entry"),publicKey()),Ok);
    const auto a=record("A"); ASSERT_EQ(proof.append(a.view()),Ok);
    EXPECT_EQ(proof.finishPublicVerify(proofs("one_entry")),Ok);
    EXPECT_TRUE(faults.failAllocation);
}
TEST_F(VaultV2Test, SessionTemporaryMemoryRefusalIsRecoverable) {
    ResetFaults reset;
    QTemporaryDir dir; ASSERT_TRUE(dir.isValid());
    passwall::services::VaultV2Session session; std::string error;
    ASSERT_TRUE(session.create(dir.filePath("vault.pwdb").toStdString(),"fictitious master",error)) << error;
    const auto before=session.evidence();
    Credential output; passwall::services::CredentialFailure failure{}; bool protectionFailed=false;
    faults.failLock=true;
    EXPECT_FALSE(session.get(passwall::models::EntryId{},output,error,&failure,&protectionFailed));
    EXPECT_EQ(failure,passwall::services::CredentialFailure::None);
    EXPECT_TRUE(protectionFailed); EXPECT_TRUE(output.password.empty());
    EXPECT_EQ(session.evidence(),before);
    EXPECT_TRUE(session.visitSummaries([](const auto&) { return true; },error));
}
TEST_F(VaultV2Test, SessionRootLoanFailureRevokesAuthorityBeforeReadResult) {
    ResetFaults reset;
    QTemporaryDir dir; ASSERT_TRUE(dir.isValid());
    passwall::services::VaultV2Session session; std::string error;
    ASSERT_TRUE(session.create(dir.filePath("vault.pwdb").toStdString(),"fictitious master",error)) << error;
    passwall::services::CredentialFailure failure{}; int callbacks=0;
    // Verification's first subkey derivation closes candidate then root loans.
    faults.failNoaccessAfter=3;
    EXPECT_FALSE(session.visitSummaries([&](const auto&) { ++callbacks; return true; },error,&failure));
    EXPECT_EQ(failure,passwall::services::CredentialFailure::MemoryProtectionLost);
    EXPECT_EQ(callbacks,0); EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
}
TEST_F(VaultV2Test, SessionActualCommitWithUncertainResultRevokesAndPublishesNoId) {
    ResetFaults reset;
    QTemporaryDir dir; ASSERT_TRUE(dir.isValid());
    const auto path=dir.filePath("vault.pwdb").toStdString();
    passwall::services::VaultV2Session session; std::string error;
    ASSERT_TRUE(session.create(path,"fictitious master",error)) << error;
    auto c=credential("A"); const auto oldId=c.id; const auto oldVersion=c.version;
    passwall::services::CredentialFailure failure{};
    faults.failAfterWriteCommit=true;
    EXPECT_FALSE(session.add(c,error,&failure));
    EXPECT_FALSE(faults.failAfterWriteCommit);
    EXPECT_EQ(failure,passwall::services::CredentialFailure::WriteUncertain);
    EXPECT_EQ(c.id,oldId); EXPECT_EQ(c.version,oldVersion);
    EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
    passwall::services::VaultV2Session fresh;
    ASSERT_TRUE(fresh.unlock(path,"fictitious master",error)) << error;
    int count=0;
    ASSERT_TRUE(fresh.visitSummaries([&](const auto&) { ++count; return true; },error));
    EXPECT_EQ(count,1);
}
TEST_F(VaultV2Test, SessionReadCompletionFailureDiscardsSelectedCredential) {
    ResetFaults reset;
    QTemporaryDir dir; ASSERT_TRUE(dir.isValid());
    passwall::services::VaultV2Session session; std::string error;
    ASSERT_TRUE(session.create(dir.filePath("vault.pwdb").toStdString(),"fictitious master",error)) << error;
    auto c=credential("A"); ASSERT_TRUE(session.add(c,error)) << error;
    const auto before=session.evidence();
    Credential output; passwall::services::CredentialFailure failure{};
    faults.failAfterReadCommit=true; int selections=0;
    EXPECT_FALSE(session.getIf(c.id,[&](const auto&) { ++selections; return true; },output,error,&failure));
    EXPECT_FALSE(faults.failAfterReadCommit);
    EXPECT_EQ(selections,1); EXPECT_TRUE(output.password.empty());
    EXPECT_EQ(failure,passwall::services::CredentialFailure::None);
    EXPECT_EQ(session.evidence(),before);
    ASSERT_TRUE(session.get(c.id,output,error)) << error;
}
TEST_F(VaultV2Test, SessionCreationSyncFailureBeforePublicationDoesNotAdmit) {
    ResetFaults reset;
    QTemporaryDir dir; ASSERT_TRUE(dir.isValid());
    const auto path=dir.filePath("vault.pwdb");
    passwall::services::VaultV2Session session; std::string error;
    faults.failFsyncAfter=1;
    EXPECT_FALSE(session.create(path.toStdString(),"fictitious master",error));
    EXPECT_EQ(faults.failFsyncAfter,0); EXPECT_FALSE(QFile::exists(path));
    EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
}
TEST_F(VaultV2Test, SessionCreationSyncFailureAfterPublicationPreservesCandidate) {
    ResetFaults reset;
    QTemporaryDir dir; ASSERT_TRUE(dir.isValid());
    const auto path=dir.filePath("vault.pwdb");
    passwall::services::VaultV2Session session; std::string error;
    faults.failFsyncAfter=2;
    EXPECT_FALSE(session.create(path.toStdString(),"fictitious master",error));
    EXPECT_EQ(faults.failFsyncAfter,0); EXPECT_TRUE(QFile::exists(path));
    EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
    ASSERT_TRUE(session.unlock(path.toStdString(),"fictitious master",error)) << error;
}
TEST_F(VaultV2Test, AbandonedProofWipesKeyedState) {
    ResetFaults reset; auto dek=root(); faults.trackHash=true;
    { v2::ContentProof proof; ASSERT_EQ(proof.beginCreate(metadata(),dek),Ok); ASSERT_NE(faults.tracked,nullptr); }
    EXPECT_TRUE(faults.wiped); EXPECT_EQ(faults.tracked,nullptr); EXPECT_TRUE(dek.sealed());
}
} // namespace
#endif

namespace {
namespace storage = passwall::storage;
using Profile = storage::SqliteConnectionProfile;
using Schema = storage::VaultSchemaVersion;
using Scope = storage::V2VerificationScope;
using Failure = storage::V2SqlResult::Failure;
using Mutation = storage::V2MutationKind;
using Verified = storage::V2VerifiedContent;
using Stored = storage::V2StoredContent;

// Real private SQLite files, no physical/publication assumptions: these tests
// exercise the in-transaction kernel, not the R3 lifecycle or session owners.
class VaultV2SqlTest : public VaultV2Test {
protected:
    QTemporaryDir directory;
    sqlite3* db = nullptr;
    QByteArray path;
    std::string error;
    Verified initial;

    void SetUp() override {
        VaultV2Test::SetUp();
        if (HasFatalFailure()) return;
        ASSERT_TRUE(directory.isValid());
        path = QFile::encodeName(directory.filePath(QStringLiteral("test-v2.pwdb")));
        ASSERT_TRUE(openRaw(SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
        ASSERT_TRUE(configure(Profile::Creation)) << error;
        ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
        auto dek = root();
        ASSERT_TRUE(static_cast<bool>(storage::initializeV2Content(db,metadata(),dek,initial,error))) << error;
        ASSERT_EQ(initial.stored.proofs.mac,proofs("empty_initial").mac);
        ASSERT_EQ(initial.stored.proofs.signature,proofs("empty_initial").signature);
        ASSERT_EQ(initial.publicKey,publicKey());
        ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
        ASSERT_TRUE(openRaw());
        ASSERT_TRUE(configure(Profile::ReadWrite)) << error;
    }
    void TearDown() override {
        if (db) {
            EXPECT_EQ(sqlite3_next_stmt(db,nullptr),nullptr);
            EXPECT_EQ(sqlite3_close_v2(db),SQLITE_OK);
            db = nullptr;
        }
    }
    bool openRaw(int flags = SQLITE_OPEN_READWRITE) {
        if (db) {
            if (sqlite3_close(db) != SQLITE_OK) return false;
            db = nullptr;
        }
        if (sqlite3_open_v2(path.constData(),&db,flags | SQLITE_OPEN_NOFOLLOW | SQLITE_OPEN_FULLMUTEX,nullptr) != SQLITE_OK)
            return false;
        return sqlite3_extended_result_codes(db,1) == SQLITE_OK;
    }
    bool configure(Profile profile, Schema version = Schema::V2, bool* invalid = nullptr) {
        return storage::configureSqliteConnection(db,error,profile,invalid,version);
    }
    int exec(const char* sql) { return sqlite3_exec(db,sql,nullptr,nullptr,nullptr); }
    int prepareCode(const char* sql) {
        sqlite3_stmt* statement = nullptr;
        const int rc = sqlite3_prepare_v2(db,sql,-1,&statement,nullptr);
        if (statement) sqlite3_finalize(statement);
        return rc;
    }
    // Test-only insertion of the independent, already encrypted records.
    int insertRecord(const Record& r) {
        sqlite3_stmt* statement = nullptr;
        int rc = sqlite3_prepare_v2(db,"INSERT INTO entries VALUES(?,?,?,?);",-1,&statement,nullptr);
        if (rc == SQLITE_OK) rc = sqlite3_bind_blob(statement,1,r.id.data(),static_cast<int>(r.id.size()),SQLITE_TRANSIENT);
        if (rc == SQLITE_OK) rc = sqlite3_bind_int64(statement,2,r.version);
        if (rc == SQLITE_OK) rc = sqlite3_bind_blob(statement,3,r.data.nonce.data(),static_cast<int>(r.data.nonce.size()),SQLITE_TRANSIENT);
        if (rc == SQLITE_OK) rc = sqlite3_bind_blob(statement,4,r.data.ciphertext.data(),static_cast<int>(r.data.ciphertext.size()),SQLITE_TRANSIENT);
        if (rc == SQLITE_OK) rc = sqlite3_step(statement);
        if (statement) sqlite3_finalize(statement);
        return rc;
    }
    static int setProofsOn(sqlite3* connection, const v2::StateId& state, const v2::Proofs& p) {
        sqlite3_stmt* statement = nullptr;
        int rc = sqlite3_prepare_v2(connection,"UPDATE vault_metadata SET state_id=?,global_mac=?,signature=? WHERE id=1;",-1,&statement,nullptr);
        if (rc == SQLITE_OK) rc = sqlite3_bind_blob(statement,1,state.data(),static_cast<int>(state.size()),SQLITE_TRANSIENT);
        if (rc == SQLITE_OK) rc = sqlite3_bind_blob(statement,2,p.mac.data(),static_cast<int>(p.mac.size()),SQLITE_TRANSIENT);
        if (rc == SQLITE_OK) rc = sqlite3_bind_blob(statement,3,p.signature.data(),static_cast<int>(p.signature.size()),SQLITE_TRANSIENT);
        if (rc == SQLITE_OK) rc = sqlite3_step(statement);
        if (statement) sqlite3_finalize(statement);
        return rc;
    }
    int setProofs(const v2::StateId& state, const v2::Proofs& p) { return setProofsOn(db,state,p); }
    int setVectorState(const char* name) { return setProofs(metadata(name).stateId,proofs(name)); }
    storage::V2SqlResult verify(const SecureBuffer& dek, Verified& output, Scope scope = Scope::Proofs,
        const storage::V2StateReference* expected = nullptr) {
        return storage::verifyV2Content(db,dek,scope,expected,output,error);
    }
    storage::V2SqlResult mutate(const SecureBuffer& dek,const storage::V2StateReference& expected,
        Mutation kind,const passwall::models::EntryId& id,const Credential* input,Verified& output) {
        return storage::mutateV2Content(db,dek,expected,kind,id,input,output,error);
    }
};

TEST_F(VaultV2SqlTest, EmptyInitializationMatchesIndependentProofAndCanBeReadOnTrueReadOnlyHandle) {
    ASSERT_TRUE(openRaw(SQLITE_OPEN_READONLY));
    ASSERT_TRUE(configure(Profile::ReadOnly)) << error;
    EXPECT_EQ(sqlite3_db_readonly(db,"main"),1);
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    Stored raw;
    ASSERT_TRUE(static_cast<bool>(storage::readV2StoredContent(db,raw,error))) << error;
    EXPECT_EQ(v2::encodeHeader(raw.metadata),v2::encodeHeader(metadata()));
    auto dek = root(); Verified verified;
    const auto expected = initial.reference();
    ASSERT_TRUE(static_cast<bool>(verify(dek,verified,Scope::Admission,&expected))) << error;
    EXPECT_EQ(verified.reference(),expected);
    EXPECT_EQ(verified.stored.proofs.signature,proofs("empty_initial").signature);
    EXPECT_EQ(sqlite3_txn_state(db,"main"),SQLITE_TXN_READ);
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    EXPECT_EQ(sqlite3_txn_state(db,"main"),SQLITE_TXN_NONE);
}

TEST_F(VaultV2SqlTest, V1AndV2SchemasAreNeverSilentlyInterchangeable) {
    bool invalid = false;
    ASSERT_TRUE(openRaw());
    EXPECT_FALSE(configure(Profile::ReadOnly,Schema::V1,&invalid));
    EXPECT_TRUE(invalid);
    EXPECT_EQ(sqlite3_limit(db,SQLITE_LIMIT_LENGTH,-1),storage::SqliteMaxRecordBytes);
    ASSERT_TRUE(openRaw());
    ASSERT_TRUE(configure(Profile::ReadOnly,Schema::V2)) << error;
    EXPECT_EQ(sqlite3_limit(db,SQLITE_LIMIT_LENGTH,-1),storage::SqliteV2MaxRecordBytes);
    // A V1 file with the exact canonical old schema is refused by V2 too.
    path = QFile::encodeName(directory.filePath(QStringLiteral("test-v1.pwdb")));
    ASSERT_TRUE(openRaw(SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
    ASSERT_EQ(exec(storage::VaultMetadataSchema),SQLITE_OK);
    ASSERT_EQ(exec(storage::VaultEntriesSchema),SQLITE_OK);
    ASSERT_TRUE(configure(Profile::ReadOnly,Schema::V1)) << error;
    ASSERT_TRUE(openRaw());
    invalid = false;
    EXPECT_FALSE(configure(Profile::ReadOnly,Schema::V2,&invalid));
    EXPECT_TRUE(invalid);
}

TEST_F(VaultV2SqlTest, ReadWriteAuthorizerRestrictsMetadataToExactlyThreeColumns) {
    for (const char* sql : {
        "INSERT INTO vault_metadata(id) VALUES(1);", "DELETE FROM vault_metadata;",
        "UPDATE vault_metadata SET vault_id=vault_id;", "UPDATE vault_metadata SET salt=salt;",
        "UPDATE vault_metadata SET format_version=2;", "UPDATE vault_metadata SET argon2_operations=3;",
        "UPDATE vault_metadata SET argon2_memory=268435456;", "UPDATE vault_metadata SET wrap_nonce=wrap_nonce;",
        "UPDATE vault_metadata SET wrapped_dek=wrapped_dek;", "UPDATE vault_metadata SET id=1;",
        "UPDATE vault_metadata SET global_mac=global_mac,salt=salt;",
        "DROP TABLE entries;", "CREATE INDEX extra ON entries(nonce);", "ATTACH DATABASE ':memory:' AS other;"})
        EXPECT_EQ(prepareCode(sql),SQLITE_AUTH) << sql;
    EXPECT_EQ(prepareCode("UPDATE vault_metadata SET state_id=?,global_mac=?,signature=? WHERE id=1;"),SQLITE_OK);
    EXPECT_EQ(prepareCode("INSERT INTO entries VALUES(?,?,?,?);"),SQLITE_OK);
    EXPECT_EQ(prepareCode("UPDATE entries SET nonce=?;"),SQLITE_OK);
    EXPECT_EQ(prepareCode("DELETE FROM entries;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, LogicalReadOnlyOnWritableHandleAllowsExplicitReadButDeniesBusinessWrites) {
    ASSERT_TRUE(openRaw());
    ASSERT_TRUE(configure(Profile::ReadOnly)) << error;
    EXPECT_EQ(sqlite3_db_readonly(db,"main"),0);
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    for (const char* sql : {"INSERT INTO entries VALUES(?,?,?,?);", "DELETE FROM entries;",
         "UPDATE entries SET ciphertext=?;", "UPDATE vault_metadata SET global_mac=?;",
         "INSERT INTO vault_metadata(id) VALUES(1);", "DELETE FROM vault_metadata;"})
        EXPECT_EQ(prepareCode(sql),SQLITE_AUTH) << sql;
    auto dek = root(); Verified verified;
    ASSERT_TRUE(static_cast<bool>(verify(dek,verified))) << error;
    EXPECT_EQ(sqlite3_txn_state(db,"main"),SQLITE_TXN_READ);
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, StrictSchemaBoundsAndMaximumRecordAreEnforcedBySQLite) {
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    auto bad = record("A");
    bad.version = 1;
    EXPECT_EQ(insertRecord(bad)&0xff,SQLITE_CONSTRAINT);
    bad.version = 2;
    for (std::size_t n : {271u,273u,16384u,16401u}) {
        bad.data.ciphertext.resize(n);
        EXPECT_EQ(insertRecord(bad)&0xff,SQLITE_CONSTRAINT) << n;
    }
    // A TEXT value of the correct length cannot be stored in a BLOB column.
    {
        sqlite3_stmt* statement = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(db,"INSERT INTO entries VALUES(?,2,?,?);",-1,&statement,nullptr),SQLITE_OK);
        std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)> owned(statement,sqlite3_finalize);
        bad.data.ciphertext.resize(272);
        ASSERT_EQ(sqlite3_bind_text(statement,1,"0123456789abcdef",16,SQLITE_STATIC),SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(statement,2,bad.data.nonce.data(),24,SQLITE_TRANSIENT),SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(statement,3,bad.data.ciphertext.data(),272,SQLITE_TRANSIENT),SQLITE_OK);
        EXPECT_EQ(sqlite3_step(statement),SQLITE_CONSTRAINT_DATATYPE);
    }
    // The full maximum row must fit, including nonce, ID and SQL row framing.
    bad.data.ciphertext.resize(16400);
    EXPECT_EQ(insertRecord(bad),SQLITE_DONE);
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, ExplicitTransactionAndWriteStateAreRequiredBeforeAnyMutation) {
    auto dek = root(); Verified out = initial; Stored raw = initial.stored;
    EXPECT_EQ(storage::readV2StoredContent(db,raw,error).failure,Failure::Boundary);
    EXPECT_EQ(raw.proofs.mac,v2::Mac{});
    EXPECT_EQ(verify(dek,out).failure,Failure::Boundary);
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    auto input = credential("A");
    EXPECT_EQ(mutate(dek,initial.reference(),Mutation::Add,input.id,&input,out).failure,Failure::Boundary);
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    ASSERT_TRUE(static_cast<bool>(verify(dek,out))) << error;
    ASSERT_EQ(sqlite3_txn_state(db,"main"),SQLITE_TXN_READ);
    EXPECT_EQ(mutate(dek,initial.reference(),Mutation::Add,input.id,&input,out).failure,Failure::Boundary);
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, StoredIndependentVectorsAreVerifiedInBinaryOrderAndEveryEntryAdmitted) {
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    // A > B in binary order, but deliberately insert A first.
    ASSERT_EQ(insertRecord(record("A")),SQLITE_DONE);
    ASSERT_EQ(insertRecord(record("B")),SQLITE_DONE);
    ASSERT_EQ(setVectorState("two_entries"),SQLITE_DONE);
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    ASSERT_TRUE(openRaw(SQLITE_OPEN_READONLY));
    ASSERT_TRUE(configure(Profile::ReadOnly)) << error;
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    auto dek = root(); Verified out;
    ASSERT_TRUE(static_cast<bool>(verify(dek,out,Scope::Admission))) << error;
    EXPECT_EQ(out.stored.proofs.mac,proofs("two_entries").mac);
    EXPECT_EQ(out.stored.proofs.signature,proofs("two_entries").signature);
    EXPECT_EQ(out.publicKey,publicKey());
    EXPECT_EQ(exec("COMMIT;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, ReplayedAuthenticStateCannotAuthorizeMutationOrReplaceSessionReference) {
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    ASSERT_EQ(setVectorState("empty_again"),SQLITE_DONE);
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    auto dek = root(); Verified out;
    ASSERT_TRUE(static_cast<bool>(verify(dek,out))) << error; // no persistent anchor
    EXPECT_EQ(out.stored.metadata.stateId,metadata("empty_again").stateId);
    const auto expected = initial.reference();
    EXPECT_EQ(verify(dek,out,Scope::Proofs,&expected).failure,Failure::InvalidVault);
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    const auto changes = sqlite3_total_changes(db);
    auto input = credential("A");
    EXPECT_EQ(mutate(dek,expected,Mutation::Add,input.id,&input,out).failure,Failure::InvalidVault);
    EXPECT_EQ(sqlite3_total_changes(db),changes);
    EXPECT_EQ(out.stored.proofs.mac,v2::Mac{});
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, InvalidProofOrMissingEntryPreventsAllBusinessWrites) {
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    ASSERT_EQ(setVectorState("one_entry"),SQLITE_DONE); // but entries are still empty
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    auto dek = root(); Verified out;
    auto input = credential("B");
    const auto changes = sqlite3_total_changes(db);
    auto result = mutate(dek,initial.reference(),Mutation::Add,input.id,&input,out);
    EXPECT_EQ(result.failure,Failure::InvalidVault);
    EXPECT_EQ(result.cryptoError,CryptoError::AuthenticationFailed);
    EXPECT_EQ(sqlite3_total_changes(db),changes);
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, GlobalProofsAloneDoNotAdmitInvalidIndividualAead) {
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    auto invalid = record("A"); invalid.data.ciphertext.back() ^= 1;
    ASSERT_EQ(insertRecord(invalid),SQLITE_DONE);
    auto dek = root(); v2::ContentProof proof;
    const auto m = metadata("one_entry");
    ASSERT_EQ(proof.beginCreate(m,dek),Ok);
    ASSERT_EQ(proof.append(invalid.view()),Ok);
    v2::Proofs p; ASSERT_EQ(proof.finishCreate(p),Ok);
    ASSERT_EQ(setProofs(m.stateId,p),SQLITE_DONE);
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    Verified out;
    ASSERT_TRUE(static_cast<bool>(verify(dek,out))) << error;
    auto result = verify(dek,out,Scope::Admission);
    EXPECT_EQ(result.failure,Failure::InvalidVault);
    EXPECT_EQ(result.cryptoError,CryptoError::AuthenticationFailed);
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, CreationCannotBeUsedToRepairOrResignExistingContent) {
    auto dek = root(); Verified out = initial;
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    const auto changes = sqlite3_total_changes(db);
    auto result = storage::initializeV2Content(db,metadata(),dek,out,error);
    EXPECT_EQ(result.failure,Failure::InvalidVault);
    EXPECT_EQ(sqlite3_total_changes(db),changes);
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
    ASSERT_TRUE(openRaw());
    ASSERT_EQ(exec("DELETE FROM vault_metadata;"),SQLITE_OK);
    ASSERT_TRUE(configure(Profile::ReadOnly)) << error;
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    EXPECT_EQ(verify(dek,out).failure,Failure::InvalidVault);
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, AddUpdateRemoveAndRollbackKeepProofsAtomicAndRenewState) {
    auto dek = root(); auto input = credential("A");
    auto ref = initial.reference(); Verified added,updated,removed,observed;
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    ASSERT_TRUE(static_cast<bool>(mutate(dek,ref,Mutation::Add,input.id,&input,added))) << error;
    EXPECT_NE(added.reference().stateId,ref.stateId);
    EXPECT_NE(added.stored.proofs.mac,initial.stored.proofs.mac);
    // The candidate is in the transaction, not yet committed or published.
    auto candidateRef = added.reference();
    ASSERT_TRUE(static_cast<bool>(verify(dek,observed,Scope::Admission,&candidateRef))) << error;
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    ASSERT_TRUE(static_cast<bool>(verify(dek,observed,Scope::Admission,&ref))) << error;
    EXPECT_EQ(exec("COMMIT;"),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    ASSERT_TRUE(static_cast<bool>(mutate(dek,ref,Mutation::Add,input.id,&input,added))) << error;
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    ref = added.reference();
    input.password = "fictional modified password";
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    ASSERT_TRUE(static_cast<bool>(mutate(dek,ref,Mutation::Update,input.id,&input,updated))) << error;
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    EXPECT_NE(updated.reference().stateId,ref.stateId);
    ref = updated.reference();
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    ASSERT_TRUE(static_cast<bool>(mutate(dek,ref,Mutation::Remove,input.id,nullptr,removed))) << error;
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    EXPECT_NE(removed.reference().stateId,ref.stateId);
    EXPECT_NE(removed.reference().stateId,initial.reference().stateId);
    EXPECT_NE(removed.stored.proofs.mac,initial.stored.proofs.mac);
    EXPECT_NE(removed.stored.proofs.signature,initial.stored.proofs.signature);
    ASSERT_TRUE(openRaw(SQLITE_OPEN_READONLY));
    ASSERT_TRUE(configure(Profile::ReadOnly)) << error;
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    ref = removed.reference();
    ASSERT_TRUE(static_cast<bool>(verify(dek,observed,Scope::Admission,&ref))) << error;
    EXPECT_EQ(observed.stored.proofs.mac,removed.stored.proofs.mac);
    EXPECT_EQ(exec("COMMIT;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, FailureWritingProofsAfterEntryMutationReturnsNoCandidateAndRollbackPreservesState) {
    auto dek = root(); auto input = credential("A"); Verified out = initial;
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    // Fault injected only in the test connection: deny proof UPDATE after the
    // real entry INSERT. Reapply the normal policy on a new connection below.
    ASSERT_EQ(sqlite3_set_authorizer(db,[](void*,int action,const char* table,const char*,const char*,const char*) {
        return action == SQLITE_UPDATE && table && std::strcmp(table,"vault_metadata") == 0 ? SQLITE_DENY : SQLITE_OK;
    },nullptr),SQLITE_OK);
    const auto changes = sqlite3_total_changes(db);
    const auto result = mutate(dek,initial.reference(),Mutation::Add,input.id,&input,out);
    EXPECT_EQ(result.failure,Failure::Sqlite);
    EXPECT_EQ(result.sqliteCode&0xff,SQLITE_AUTH);
    EXPECT_EQ(sqlite3_total_changes(db),changes+1);
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    EXPECT_EQ(out.stored.proofs.mac,v2::Mac{});
    ASSERT_EQ(exec("ROLLBACK;"),SQLITE_OK);
    ASSERT_TRUE(openRaw());
    ASSERT_TRUE(configure(Profile::ReadWrite)) << error;
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    const auto expected = initial.reference();
    ASSERT_TRUE(static_cast<bool>(verify(dek,out,Scope::Admission,&expected))) << error;
    EXPECT_EQ(exec("COMMIT;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, ExtraSchemaObjectIsRefusedEvenWithAuthenticMetadataAndEntries) {
    ASSERT_TRUE(openRaw());
    ASSERT_EQ(exec("CREATE TABLE unexpected(x);"),SQLITE_OK);
    bool invalid = false;
    EXPECT_FALSE(configure(Profile::ReadOnly,Schema::V2,&invalid));
    EXPECT_TRUE(invalid);
}

TEST_F(VaultV2SqlTest, CreationAndItsProofsAreRolledBackTogether) {
    path = QFile::encodeName(directory.filePath(QStringLiteral("rollback-new-v2.pwdb")));
    ASSERT_TRUE(openRaw(SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
    ASSERT_TRUE(configure(Profile::Creation)) << error;
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    auto dek = root(); Verified candidate;
    ASSERT_TRUE(static_cast<bool>(storage::initializeV2Content(db,metadata(),dek,candidate,error))) << error;
    EXPECT_EQ(prepareCode("INSERT INTO entries VALUES(?,?,?,?);"),SQLITE_AUTH);
    EXPECT_EQ(prepareCode("UPDATE vault_metadata SET global_mac=?;"),SQLITE_AUTH);
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
    ASSERT_TRUE(openRaw());
    // Creation profile checks that the file's schema is again empty.
    ASSERT_TRUE(configure(Profile::Creation)) << error;
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    ASSERT_TRUE(static_cast<bool>(storage::initializeV2Content(db,metadata(),dek,candidate,error))) << error;
    EXPECT_EQ(candidate.stored.proofs.signature,proofs("empty_initial").signature);
    EXPECT_EQ(exec("COMMIT;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, ReadSnapshotPreventsWriterCommitUntilReadEndsAndNextReadChecksNewState) {
    ASSERT_TRUE(openRaw());
    ASSERT_TRUE(configure(Profile::ReadOnly)) << error;
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    auto dek = root(); Verified observed;
    const auto expected = initial.reference();
    ASSERT_TRUE(static_cast<bool>(verify(dek,observed,Scope::Proofs,&expected))) << error;
    ASSERT_EQ(sqlite3_txn_state(db,"main"),SQLITE_TXN_READ);
    sqlite3* other = nullptr;
    const int opened = sqlite3_open_v2(path.constData(),&other,SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW,nullptr);
    std::unique_ptr<sqlite3,decltype(&sqlite3_close_v2)> writer(other,sqlite3_close_v2);
    ASSERT_EQ(opened,SQLITE_OK);
    ASSERT_TRUE(storage::configureSqliteConnection(other,error,Profile::ReadWrite,nullptr,Schema::V2)) << error;
    // Test only: avoid waiting three seconds for a deterministically held read lock.
    ASSERT_EQ(sqlite3_busy_timeout(other,0),SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(other,"BEGIN IMMEDIATE;",nullptr,nullptr,nullptr),SQLITE_OK);
    ASSERT_EQ(setProofsOn(other,metadata("empty_again").stateId,proofs("empty_again")),SQLITE_DONE);
    EXPECT_EQ(sqlite3_exec(other,"COMMIT;",nullptr,nullptr,nullptr)&0xff,SQLITE_BUSY);
    EXPECT_EQ(sqlite3_txn_state(other,"main"),SQLITE_TXN_WRITE);
    ASSERT_TRUE(static_cast<bool>(verify(dek,observed,Scope::Proofs,&expected))) << error;
    EXPECT_EQ(observed.reference(),expected);
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(other,"COMMIT;",nullptr,nullptr,nullptr),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    EXPECT_EQ(verify(dek,observed,Scope::Proofs,&expected).failure,Failure::InvalidVault);
    EXPECT_EQ(observed.publicKey,v2::PublicKey{});
    ASSERT_TRUE(static_cast<bool>(verify(dek,observed))) << error;
    EXPECT_EQ(observed.stored.metadata.stateId,metadata("empty_again").stateId);
    EXPECT_EQ(exec("COMMIT;"),SQLITE_OK);
}

TEST_F(VaultV2SqlTest, AlteredSignatureWithValidMacPreventsMutation) {
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    auto p = proofs("empty_initial"); p.signature[0] ^= 1;
    ASSERT_EQ(setProofs(metadata().stateId,p),SQLITE_DONE);
    ASSERT_EQ(exec("COMMIT;"),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    auto dek = root(); auto input = credential("A"); Verified out = initial;
    const auto changes = sqlite3_total_changes(db);
    EXPECT_EQ(mutate(dek,initial.reference(),Mutation::Add,input.id,&input,out).failure,Failure::InvalidVault);
    EXPECT_EQ(sqlite3_total_changes(db),changes);
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    EXPECT_EQ(exec("ROLLBACK;"),SQLITE_OK);
}

#ifdef PASSWALL_V2_FAULT_INJECTION
TEST_F(VaultV2SqlTest, TemporarySecureAllocationRefusalLeavesRootAndOldContentIntact) {
    ResetFaults reset;
    auto dek = root(); auto input = credential("A"); Verified out = initial;
    ASSERT_EQ(exec("BEGIN IMMEDIATE;"),SQLITE_OK);
    const auto changes = sqlite3_total_changes(db);
    faults.failAllocation = true;
    const auto result = mutate(dek,initial.reference(),Mutation::Add,input.id,&input,out);
    EXPECT_EQ(result.failure,Failure::Crypto);
    EXPECT_EQ(result.cryptoError,CryptoError::AllocationFailed);
    EXPECT_EQ(sqlite3_total_changes(db),changes);
    EXPECT_TRUE(dek.sealed());
    EXPECT_EQ(out.publicKey,v2::PublicKey{});
    ASSERT_EQ(exec("ROLLBACK;"),SQLITE_OK);
    ASSERT_EQ(exec("BEGIN DEFERRED;"),SQLITE_OK);
    const auto expected = initial.reference();
    ASSERT_TRUE(static_cast<bool>(verify(dek,out,Scope::Admission,&expected))) << error;
    EXPECT_EQ(exec("COMMIT;"),SQLITE_OK);
}
#endif
} // namespace
