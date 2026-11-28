# Verify the actual build artifacts, not a mock of the admission policy.
# Run against unstripped Linux build executables (before installation).
foreach(binary IN ITEMS "${APP}" "${WORKER}")
    execute_process(COMMAND "${NM}" --demangle --defined-only "${binary}"
        RESULT_VARIABLE status OUTPUT_VARIABLE symbols ERROR_VARIABLE diagnostic)
    if(NOT status STREQUAL "0")
        message(FATAL_ERROR "Cannot inspect ${binary}: ${diagnostic}")
    endif()
    if("${binary}" STREQUAL "${APP}")
        set(required "prepare(")
    else()
        set(required "receiveDelegation(")
    endif()
    string(FIND "${symbols}" "VaultReplacementAuthorization::${required}" positive)
    if(positive EQUAL -1)
        message(FATAL_ERROR "No inspectable restoration implementation in ${binary}")
    endif()
    foreach(legacy IN ITEMS "selectPrincipal(" "reserve(" "verifyUnexchangedFiles(" "verifyExchangedFiles(")
        string(FIND "${symbols}" "VaultReplacementAuthorization::${legacy}" found)
        if(NOT found EQUAL -1)
            message(FATAL_ERROR "Historical live transition ${legacy} present in ${binary}")
        endif()
    endforeach()
    foreach(legacy IN ITEMS "VaultRecoveryController::" "MainWindow::requestReplacementRecovery("
            "MainWindow::requestHistoricalAbandonment("
            "VaultRestoreController::recoveryConfirmed(" "VaultReplacementAuthorization::inspectRecovery("
            "VaultReplacementAuthorization::recoverLocked(" "VaultReplacementAuthorization::recoverImpl("
            "VaultReplacementAuthorization::resumeFinalizationImpl("
            "VaultReplacementAuthorization::confirmPublicationIdentity("
            "VaultReplacementAuthorization::resolveConfirmedPublication(")
        string(FIND "${symbols}" "${legacy}" found)
        if(NOT found EQUAL -1)
            message(FATAL_ERROR "Historical recovery action ${legacy} present in ${binary}")
        endif()
    endforeach()
endforeach()
