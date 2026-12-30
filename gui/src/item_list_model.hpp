#pragma once

#include <cipherkeeper/storage/item_index.hpp>

#include <QAbstractTableModel>
#include <QModelIndex>
#include <QVariant>

#include <cstddef>
#include <string_view>
#include <vector>

namespace ck::gui {

// Feeds the item list: one row per matching item, with its title and type.
//
// Titles stay in the ItemIndex's secure memory. A title becomes a QString only when the view asks for that row, which
// it does for the rows it draws. Qt keeps its own copies of drawn text, which we can't reach or wipe.
class ItemListModel final : public QAbstractTableModel {
  public:
    static constexpr int title_column = 0;
    static constexpr int type_column = 1;
    static constexpr int column_count = 2;

    using QAbstractTableModel::QAbstractTableModel;

    // Shows every item of `index`. An empty index clears the list and wipes the old titles.
    void set_items(ItemIndex index);
    // Shows only items whose title contains `query`, or every item if it's empty.
    void filter(std::string_view query);

    [[nodiscard]] const ItemIndex& items() const noexcept { return index_; }

    [[nodiscard]] int rowCount(const QModelIndex& parent = {}) const override;
    [[nodiscard]] int columnCount(const QModelIndex& parent = {}) const override;
    [[nodiscard]] QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation,
                                      int role = Qt::DisplayRole) const override;

  private:
    ItemIndex index_;
    std::vector<std::size_t> rows_; // positions in index_ of the items shown
};

} // namespace ck::gui
