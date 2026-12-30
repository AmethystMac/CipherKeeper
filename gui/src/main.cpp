#include "app/main_window.hpp"

#include <cipherkeeper/core.hpp>
#include <cipherkeeper/storage/vault.hpp>

#include <QApplication>
#include <QMessageBox>
#include <QString>

#include <cstdlib>
#include <exception>

int main(int argc, char* argv[]) {
    const QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("CipherKeeper"));

    try {
        if (!ck::initialize()) {
            QMessageBox::critical(nullptr, QStringLiteral("CipherKeeper"),
                                  QStringLiteral("CipherKeeper couldn't start: libsodium failed to initialize."));
            return EXIT_FAILURE;
        }
        ck::gui::MainWindow window(ck::default_vault_path());
        window.show();
        return QApplication::exec();
    } catch (const std::exception&) {
        QMessageBox::critical(nullptr, QStringLiteral("CipherKeeper"),
                              QStringLiteral("CipherKeeper stopped because of an unexpected error."));
        return EXIT_FAILURE;
    }
}
