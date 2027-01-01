#pragma once

#include <cipherkeeper/storage/vault.hpp>

#include <QString>
#include <QWidget>

#include <filesystem>
#include <functional>

class QLabel;
class QPushButton;

namespace ck::gui {

class MessageLabel;
class PasswordField;

// The first page. If the vault file exists it asks for the master password (unlock mode); if not, it asks for a new
// one twice (create mode). "Choose file…" picks another vault file, existing or new.
//
// Password boxes are copied into secure memory and emptied on every attempt, right or wrong. Errors (wrong password,
// a file that isn't a vault, I/O failures) are shown under the boxes; no exception leaves this widget.
class UnlockPage final : public QWidget {
  public:
    using UnlockedHandler = std::function<void(Vault)>;

    // `on_unlocked` receives the open vault after a successful unlock or create.
    UnlockPage(std::filesystem::path vault_path, UnlockedHandler on_unlocked, QWidget* parent = nullptr);

    // Empties the form and re-checks whether the vault file exists. Called when the vault is locked again. `message` is
    // shown until the next try, e.g. why it was locked.
    void reset(const QString& message = {});

  private:
    void update_mode();
    void choose_file();
    void submit();
    void unlock();
    void create();
    void show_error(const QString& message);
    void set_busy(bool busy, const QString& message);

    std::filesystem::path vault_path_;
    UnlockedHandler on_unlocked_;
    bool create_mode_ = false;

    QLabel* heading_ = nullptr;
    QLabel* path_label_ = nullptr;
    QPushButton* choose_button_ = nullptr;
    PasswordField* password_ = nullptr;
    QLabel* confirm_label_ = nullptr;
    PasswordField* confirm_ = nullptr;
    MessageLabel* status_ = nullptr;
    QPushButton* submit_button_ = nullptr;
};

} // namespace ck::gui
