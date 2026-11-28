#pragma once

#include "native/native_request_processor.hpp"

#include <QLocalServer>
#include <QObject>
#include <QString>
#include <functional>
#include <memory>
#include <string_view>

namespace passwall::native {

class NativeBridgeServer final : public QObject
{
    Q_OBJECT
public:
    explicit NativeBridgeServer(QObject* parent = nullptr);
    ~NativeBridgeServer() override;
    bool start(QString& error);
    bool startAtPath(const QString& socketPath, QString& error);
    void stop();
    void invalidateSession(std::uint64_t newGeneration) noexcept;
    static void invalidateCurrentSession(std::uint64_t newGeneration) noexcept;
    void setActivationHandler(std::function<void()> handler);
    void setRequestHandler(std::function<NativeRequestResponse(const NativeRequest&)> handler);
    void setPayloadSegmentAcceptedHandlerForTesting(std::function<void(std::uint64_t, std::size_t)> handler);

private:
    // QLocalServer retains the existing admission/listening policy. Override
    // incomingConnection so no QLocalSocket ever buffers sensitive bytes.
    class Listener final : public QLocalServer {
    public:
        explicit Listener(NativeBridgeServer& owner) : owner_(owner) {}
    protected:
        void incomingConnection(quintptr descriptor) override;
    private:
        NativeBridgeServer& owner_;
    };
    class ConnectionState;
    using Connection = std::shared_ptr<ConnectionState>;
    void handleConnection(int fd) noexcept;
    void readyRead(Connection connection) noexcept;
    void processFrame(Connection connection);
    void queuePublicResponse(Connection connection, std::string_view payload);
    void queueProcessorResponse(Connection connection, NativeRequestResponse&& response);
    void beginWrite(Connection connection, std::size_t size, std::uint64_t generation);
    void pumpWrite(Connection connection) noexcept;
    void abortConnection(Connection connection) noexcept;
    void releaseProcessing(Connection connection) noexcept;
    [[nodiscard]] bool isResponseSessionCurrent(std::uint64_t generation) const noexcept;

    Listener server_{*this};
    QString socketPath_;
    Connection active_;
    std::function<void()> activationHandler_;
    std::function<NativeRequestResponse(const NativeRequest&)> requestHandler_;
    std::function<void(std::uint64_t, std::size_t)> payloadSegmentAcceptedHandlerForTesting_;
    std::uint64_t activeSessionGeneration_ = 0;
};
} // namespace passwall::native
