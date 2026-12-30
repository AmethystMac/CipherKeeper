#include "models/item_list_model.hpp"

#include <cipherkeeper/model/item.hpp>

#include <QString>
#include <QUtf8StringView>

#include <utility>

namespace ck::gui {

namespace {

QString type_label(ItemType type) {
    switch (type) {
    case ItemType::login:
        return ItemListModel::tr("Login");
    case ItemType::secure_note:
        return ItemListModel::tr("Note");
    case ItemType::card:
        return ItemListModel::tr("Card");
    case ItemType::identity:
        return ItemListModel::tr("Identity");
    }
    return {};
}

QString title_label(std::string_view title) {
    return title.empty() ? ItemListModel::tr("(no title)")
                         : QString::fromUtf8(QUtf8StringView(title.data(), static_cast<qsizetype>(title.size())));
}

} // namespace

void ItemListModel::set_items(ItemIndex index) {
    std::vector<std::size_t> rows = index.search({}); // before the reset, so a throw leaves the model as it was
    beginResetModel();
    index_ = std::move(index);
    rows_ = std::move(rows);
    endResetModel();
}

void ItemListModel::filter(std::string_view query) {
    std::vector<std::size_t> rows = index_.search(query);
    beginResetModel();
    rows_ = std::move(rows);
    endResetModel();
}

int ItemListModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}

int ItemListModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : column_count;
}

QVariant ItemListModel::data(const QModelIndex& index, int role) const {
    if (role != Qt::DisplayRole || !checkIndex(index, CheckIndexOption::IndexIsValid)) {
        return {};
    }
    const ItemIndex::Entry entry = index_.entry(rows_.at(static_cast<std::size_t>(index.row())));
    return index.column() == title_column ? title_label(entry.title) : type_label(entry.type);
}

QVariant ItemListModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (role != Qt::DisplayRole || orientation != Qt::Horizontal) {
        return {};
    }
    return section == title_column ? tr("Title") : tr("Type");
}

} // namespace ck::gui
