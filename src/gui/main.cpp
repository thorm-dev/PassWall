
#include "main_window.hpp"
#include "native/native_bridge_server.hpp"
#ifdef Q_OS_LINUX
#include "platform/linux_session_monitor.hpp"
#include "platform/linux_process_memory.hpp"
#include "platform/linux_instance_lock.hpp"
#include "platform/session_lock_service.hpp"
#endif

#include <QApplication>
#include <QDebug>
#include <QPointer>
#include <cstdio>
#include <cstring>
#include <memory>
#include <utility>

int main(int argc, char* argv[])
{
    for (int index = 1; index < argc; ++index) {
        if (argv[index] && (std::strcmp(argv[index], "--version") == 0
            || std::strcmp(argv[index], "-v") == 0)) {
            std::fputs("PassWall " PASSWALL_VERSION "\n", stdout);
            return 0;
        }
    }
#ifdef Q_OS_LINUX
    if (!passwall::platform::disableCoreDumps()) {
        std::fputs("PassWall : impossible de désactiver les dumps mémoire ; démarrage refusé.\n", stderr);
        return 1;
    }
    // Outlives QApplication, the window, DBus registration and every service.
    QString instanceError;
    auto instance = passwall::platform::LinuxInstanceLock::acquire(instanceError);
    if (!instance) {
        qCritical().noquote() << instanceError;
        return 1;
    }
    if (!instance->prepareNativeBridgeSocket(instanceError)) {
        qCritical().noquote() << instanceError;
        return 1;
    }
#endif
    QApplication application(argc, argv);

    QApplication::setApplicationName("PassWall");
    QApplication::setOrganizationName("PassWall");

#ifdef Q_OS_LINUX
    // Admit the single worker before protection, GUI, bridge or secrets.
    // Failure disables restoration only; no late launch in production.
    auto restore = std::make_unique<passwall::services::RestoreJob>();
    if (!restore->preinitialize())
        qWarning().noquote() << "Restauration indisponible :" << restore->startError();
    if (!passwall::platform::protectProcessMemory()) {
        restore->cancel();
        qCritical().noquote() << "Impossible de protéger la mémoire de PassWall ; démarrage refusé.";
        return 1;
    }
#endif

    passwall::native::NativeBridgeServer bridge;

    QString bridgeError;

    if (!bridge.start(bridgeError)) {
        qWarning() << "Serveur local PassWall indisponible:"
                   << bridgeError;
    }

    passwall::gui::MainWindow window;
#ifdef Q_OS_LINUX
    window.adoptPreparedRestoreJob(std::move(restore));
#endif

#ifdef Q_OS_LINUX
    // Created after the window: its destructor still has a live vault owner.
    passwall::platform::LinuxSessionMonitor sessionMonitor(
        passwall::platform::makeLogindDBusBackend(), &application);
    passwall::platform::SessionLockService control(*instance,
        [&window](auto completion) { window.requestExternalLock(std::move(completion)); });
    Q_ASSERT(sessionMonitor.thread() == window.thread());
    const QPointer<passwall::platform::LinuxSessionMonitor> monitor(&sessionMonitor);
    const QPointer<passwall::platform::SessionLockService> guardedControl(&control);
    const auto protectionChanged = [&window, monitor, guardedControl]() {
        window.setLifecycleProtectionAvailable(monitor && monitor->protectionIsOperational() &&
            guardedControl && guardedControl->isAvailable());
    };
    window.setLifecycleProtectionValidator(
        [monitor, guardedControl]() { return monitor && monitor->protectionIsOperational() &&
            guardedControl && guardedControl->isAvailable(); },
        [monitor]() { if (monitor) monitor->invalidateProtection(); });
    QObject::connect(&sessionMonitor,
        &passwall::platform::LinuxSessionMonitor::protectionChanged,
        &window, protectionChanged,
        Qt::DirectConnection);
    QObject::connect(&control, &passwall::platform::SessionLockService::availabilityChanged,
        &window, protectionChanged, Qt::DirectConnection);
    QObject::connect(&window, &passwall::gui::MainWindow::lifecycleSecretsCleared,
        &sessionMonitor, &passwall::platform::LinuxSessionMonitor::acknowledgeLocked,
        Qt::DirectConnection);
    sessionMonitor.start();
    control.start(qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS"));
#endif

    bridge.setActivationHandler([&window]() {
        window.activateFromNativeRequest();
    });

    bridge.setRequestHandler(
        [&window](const passwall::native::NativeRequest& request) {
            return window.handleNativeRequest(request);
        });

    window.show();

    const int result = application.exec();

#ifdef Q_OS_LINUX
    control.stop(); // fail-closed cleanup before dropping the control name
    sessionMonitor.stop(); // cleanup + acknowledgement BEFORE releasing the FD
#endif
    bridge.stop();

    return result;
}
