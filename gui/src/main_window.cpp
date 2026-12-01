#include "main_window.hpp"

#include "qt_util.hpp"
#include "unlock_screen.hpp"

#include <QFont>
#include <QLabel>
#include <QPushButton>
#include <QStackedWidget>
#include <QVBoxLayout>

#include <cstddef>
#include <utility>

namespace ck::gui {

MainWindow::MainWindow(std::filesystem::path vault_path, QWidget* parent)
    : QMainWindow(parent), pages_(make_child<QStackedWidget>(this)),
      unlock_screen_(make_child<UnlockScreen>(pages_, std::move(vault_path),
                                              [this](Vault vault) { show_unlocked(std::move(vault)); })),
      // Stand-in for the item list, which comes next.
      unlocked_page_(make_child<QWidget>(pages_)), summary_(make_child<QLabel>(unlocked_page_)) {
    setWindowTitle(QStringLiteral("CipherKeeper"));
    resize(520, 380);
    setCentralWidget(pages_);
    pages_->addWidget(unlock_screen_);

    auto* layout = make_child<QVBoxLayout>(unlocked_page_);
    layout->setContentsMargins(32, 32, 32, 32);
    QFont summary_font = summary_->font();
    summary_font.setPointSizeF(summary_font.pointSizeF() * 1.4);
    summary_font.setBold(true);
    summary_->setFont(summary_font);
    layout->addWidget(summary_);
    layout->addStretch(1);
    auto* lock_button = make_child<QPushButton>(unlocked_page_, tr("Lock"));
    layout->addWidget(lock_button, 0, Qt::AlignRight);
    pages_->addWidget(unlocked_page_);

    connect(lock_button, &QPushButton::clicked, this, [this] { lock(); });

    pages_->setCurrentWidget(unlock_screen_);
}

// Called from inside UnlockScreen's error handling, so a throw here (list_items) shows as an error message there.
// The item count is read before the vault is stored, so a failure leaves the window locked.
void MainWindow::show_unlocked(Vault vault) {
    const std::size_t count = vault.list_items().size();
    vault_ = std::move(vault);
    summary_->setText(count == 1 ? tr("Vault unlocked: 1 item.") : tr("Vault unlocked: %1 items.").arg(count));
    pages_->setCurrentWidget(unlocked_page_);
}

void MainWindow::lock() {
    vault_.reset(); // destroys the Vault, which wipes the Local Vault Key
    summary_->clear();
    unlock_screen_->reset();
    pages_->setCurrentWidget(unlock_screen_);
}

} // namespace ck::gui
