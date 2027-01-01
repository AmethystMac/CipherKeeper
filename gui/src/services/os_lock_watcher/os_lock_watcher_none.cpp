// Systems where we can't tell when the computer is locked. The vault still locks when the app is idle.
#include "services/os_lock_watcher.hpp"

namespace ck::gui {

struct OsLockWatcher::Impl {};

OsLockWatcher::OsLockWatcher(Handler /*on_event*/) {}
OsLockWatcher::~OsLockWatcher() = default;

} // namespace ck::gui
