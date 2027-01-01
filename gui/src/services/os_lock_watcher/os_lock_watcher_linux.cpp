#include "services/os_lock_watcher/os_lock_watcher_linux.hpp"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QLatin1StringView>
#include <QString>

#include <memory>
#include <utility>

namespace ck::gui {

namespace {

// systemd-logind: https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html
constexpr QLatin1StringView login_service("org.freedesktop.login1");
constexpr QLatin1StringView login_path("/org/freedesktop/login1");
constexpr QLatin1StringView login_manager("org.freedesktop.login1.Manager");
constexpr QLatin1StringView login_session("org.freedesktop.login1.Session");

} // namespace

DBusLockSignals::DBusLockSignals(OsLockWatcher::Handler on_event) : on_event_(std::move(on_event)) {
    // connect() returns false without a bus. That's fine: that source then never calls back. A service that starts
    // later is still heard.
    QDBusConnection session_bus = QDBusConnection::sessionBus();
    session_bus.connect(QStringLiteral("org.freedesktop.ScreenSaver"), QStringLiteral("/org/freedesktop/ScreenSaver"),
                        QStringLiteral("org.freedesktop.ScreenSaver"), QStringLiteral("ActiveChanged"), this,
                        SLOT(on_screen_saver(bool)));
    session_bus.connect(QStringLiteral("org.gnome.ScreenSaver"), QStringLiteral("/org/gnome/ScreenSaver"),
                        QStringLiteral("org.gnome.ScreenSaver"), QStringLiteral("ActiveChanged"), this,
                        SLOT(on_screen_saver(bool)));
    QDBusConnection::systemBus().connect(login_service, login_path, login_manager, QStringLiteral("PrepareForSleep"),
                                         this, SLOT(on_prepare_for_sleep(bool)));
    find_session();
}

void DBusLockSignals::find_session() {
    // "auto" stands for the caller's session. It answers questions, but sends no messages itself.
    QDBusMessage question =
        QDBusMessage::createMethodCall(login_service, login_path + QStringLiteral("/session/auto"),
                                       QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"));
    question << QString(login_session) << QStringLiteral("Id");
    QDBusConnection::systemBus().callWithCallback(question, this, SLOT(on_session_id(QDBusVariant)));
}

void DBusLockSignals::on_session_id(const QDBusVariant& id) {
    QDBusMessage question =
        QDBusMessage::createMethodCall(login_service, login_path, login_manager, QStringLiteral("GetSession"));
    question << id.variant().toString();
    QDBusConnection::systemBus().callWithCallback(question, this, SLOT(on_session_path(QDBusObjectPath)));
}

void DBusLockSignals::on_session_path(const QDBusObjectPath& path) {
    QDBusConnection::systemBus().connect(login_service, path.path(), login_session, QStringLiteral("Lock"), this,
                                         SLOT(on_session_lock()));
}

void DBusLockSignals::on_screen_saver(bool active) {
    if (active) {
        on_event_(OsLockWatcher::Event::locked);
    }
}

void DBusLockSignals::on_session_lock() {
    on_event_(OsLockWatcher::Event::locked);
}

void DBusLockSignals::on_prepare_for_sleep(bool starting) {
    if (starting) { // false means the computer has just woken up
        on_event_(OsLockWatcher::Event::sleep);
    }
}

struct OsLockWatcher::Impl {
    explicit Impl(Handler on_event) : dbus(std::move(on_event)) {}

    DBusLockSignals dbus;
};

OsLockWatcher::OsLockWatcher(Handler on_event) : impl_(std::make_unique<Impl>(std::move(on_event))) {}
OsLockWatcher::~OsLockWatcher() = default;

} // namespace ck::gui
