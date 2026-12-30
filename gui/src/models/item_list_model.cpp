#include "models/item_list_model.hpp"

#include "util/item_type_label.hpp"
#include "util/qt_util.hpp"

#include <QString>

#include <algorithm>
#include <utility>

namespace ck::gui {

namespace {

QString title_label(std::string_view title) {
    return title.empty() ? ItemListModel::tr("(no title)") : from_utf8(title);
}

} // namespace

void ItemListModel::set_items(ItemIndex index, std::string_view query) {
    std::vector<std::size_t> rows = index.search(query); // before the reset, so a throw leaves the model as it was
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

ItemId ItemListModel::id_at(int row) const {
    return index_.entry(rows_.at(static_cast<std::size_t>(row))).id;
}

std::optional<int> ItemListModel::row_of(const ItemId& id) const {
    const auto found =
        std::ranges::find_if(rows_, [&](std::size_t position) { return index_.entry(position).id == id; });
    if (found == rows_.end()) {
        return std::nullopt;
    }
    return static_cast<int>(found - rows_.begin());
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
    return index.column() == title_column ? title_label(entry.title) : item_type_label(entry.type);
}

QVariant ItemListModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (role != Qt::DisplayRole || orientation != Qt::Horizontal) {
        return {};
    }
    return section == title_column ? tr("Title") : tr("Type");
}

} // namespace ck::gui
