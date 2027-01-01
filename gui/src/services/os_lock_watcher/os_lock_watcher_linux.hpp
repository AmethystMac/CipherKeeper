#pragma once

#include "services/os_lock_watcher.hpp"

#include <QDBusObjectPath>
#include <QDBusVariant>
#include <QObject>

namespace ck::gui {

// Receives the D-Bus messages for OsLockWatcher. Qt can deliver those only to slots, so this needs Q_OBJECT, and it's
// in a header of its own so that Qt's generated code for it stays out of our .cpp files.
class DBusLockSignals final : public QObject {
    Q_OBJECT

  public:
    explicit DBusLockSignals(OsLockWatcher::Handler on_event);

  private:
    Q_SLOT void on_screen_saver(bool active);
    Q_SLOT void on_session_lock();
    Q_SLOT void on_prepare_for_sleep(bool starting);

    // Messages about our session come from its own object, whose path has to be looked up first: ID, then path. Neither
    // step blocks. If one fails, only the session's Lock message is missed.
    void find_session();
    Q_SLOT void on_session_id(const QDBusVariant& id);
    Q_SLOT void on_session_path(const QDBusObjectPath& path);

    OsLockWatcher::Handler on_event_;
};

} // namespace ck::gui
