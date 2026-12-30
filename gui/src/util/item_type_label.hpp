#pragma once

#include <cipherkeeper/model/item.hpp>

#include <QCoreApplication>
#include <QString>

namespace ck::gui {

// The name of an item type as the user sees it.
[[nodiscard]] inline QString item_type_label(ItemType type) {
    switch (type) {
    case ItemType::login:
        return QCoreApplication::translate("ItemType", "Login");
    case ItemType::note:
        return QCoreApplication::translate("ItemType", "Note");
    case ItemType::card:
        return QCoreApplication::translate("ItemType", "Card");
    case ItemType::identity:
        return QCoreApplication::translate("ItemType", "Identity");
    }
    return {};
}

} // namespace ck::gui
