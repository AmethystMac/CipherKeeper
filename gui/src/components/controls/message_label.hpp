#pragma once

#include <QLabel>
#include <QString>

namespace ck::gui {

// A wrapping line of text under a form or list: a plain note, or an error in red.
class MessageLabel final : public QLabel {
  public:
    explicit MessageLabel(QWidget* parent = nullptr);

    // Each replaces the current message. An empty text clears it.
    void set_info(const QString& text);
    void set_error(const QString& text);
};

} // namespace ck::gui
