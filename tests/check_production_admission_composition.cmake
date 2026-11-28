# Inspect the three real, unstripped production binaries. A missing historical
# symbol alone is not sufficient: also require an inspectable operation guard.
foreach(binary IN ITEMS "${APP}" "${WORKER}" "${BACKUP}")
    execute_process(COMMAND "${NM}" --demangle --defined-only "${binary}"
        RESULT_VARIABLE status OUTPUT_VARIABLE symbols ERROR_VARIABLE diagnostic)
    if(NOT status STREQUAL "0")
        message(FATAL_ERROR "Cannot inspect ${binary}: ${diagnostic}")
    endif()
    string(FIND "${symbols}" "VaultOperationGuard::tryAccess(" positive)
    if(positive EQUAL -1)
        message(FATAL_ERROR "No inspectable physical access guard in ${binary}")
    endif()
    if("${binary}" STREQUAL "${APP}")
        string(FIND "${symbols}" "passwall::services::writeUiPreference(" preference)
        if(preference EQUAL -1)
            message(FATAL_ERROR "No inspectable UI preference boundary in ${binary}")
        endif()
    endif()
    foreach(legacy IN ITEMS "VaultPreferencesStore::checkRecoveryAccess("
            "VaultPreferencesStore::recoveryAccess(" "recoveryAllowed(" "withRecoveryRegistry(" "admitRecoveryRegistry("
            "confirmResolvedAccess(" "decodeRecoveryRecords(" "decodeLegacyIdentities(" "withLegacyIdentities("
            "encodeReplacement(" "confirmSettingsDurability("
            "VaultPreferencesStore::admitTransientReplacement("
            "VaultPreferencesStore::listForRestorationSelection("
            "VaultPreferencesStore::list(" "VaultPreferencesStore::listForDisplay("
            "readRegistryOnDisk(" "parseRegistrySnapshot(" "decodeReplacement(" "accessRegistry("
            "encodeIdentity(" "encodeReplacement("
            "VaultPreferencesStore::recognizeOrRegister("
            "VaultPreferencesStore::updateIdentityAfterReplacement("
            "VaultPreferencesStore::writeReplacementIntent("
            "VaultPreferencesStore::confirmReplacementIdentity("
            "VaultPreferencesStore::resolveReplacement("
            "VaultPreferencesStore::confirmPreparedAbandonment("
            "VaultPreferencesStore::resolvePreparedAbandonment("
            "VaultPreferencesStore::prepareMutation(" "VaultPreferencesStore::updatePreferences("
            "VaultPreferencesStore::updatePreferencesIfCurrent(" "AutomaticBackupCoordinator::trackVault("
            "MainWindow::createForHistoricalTests(" "MainWindow::recoveryAllowsCurrentSession(")
        string(FIND "${symbols}" "${legacy}" found)
        if(NOT found EQUAL -1)
            message(FATAL_ERROR "Historical admission or transition ${legacy} present in ${binary}")
        endif()
    endforeach()
endforeach()
