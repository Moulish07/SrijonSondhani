import { Check } from 'lucide-react';

/**
 * Accessible multi-select category chip picker.
 * Renders selectable chips backed by native checkboxes.
 */
export function CategorySelector({
  categories = [],
  selectedIds = [],
  onChange,
  loading = false,
  error = '',
  idPrefix = 'cat',
  emptyMessage = 'No active categories are available yet.',
}) {
  const selectedSet = new Set(selectedIds);

  function toggleCategory(categoryId) {
    if (selectedSet.has(categoryId)) {
      onChange(selectedIds.filter((id) => id !== categoryId));
    } else {
      onChange([...selectedIds, categoryId]);
    }
  }

  if (loading) {
    return <p className="field-hint">Loading categories…</p>;
  }

  if (!categories.length) {
    return <p className="field-hint">{emptyMessage}</p>;
  }

  return (
    <div className="category-selector-wrap">
      <div className="category-chip-grid" role="group" aria-label="Categories">
        {categories.map((cat) => {
          const isSelected = selectedSet.has(cat.id);
          const inputId = `${idPrefix}-${cat.id}`;
          return (
            <label
              key={cat.id}
              htmlFor={inputId}
              className={`category-chip ${isSelected ? 'is-selected' : ''} ${
                !cat.isActive ? 'is-inactive' : ''
              }`}
            >
              <input
                id={inputId}
                type="checkbox"
                className="visually-hidden"
                checked={isSelected}
                onChange={() => toggleCategory(cat.id)}
              />
              <span className="category-chip-check" aria-hidden="true">
                {isSelected && <Check size={12} strokeWidth={3} />}
              </span>
              <span>{cat.name}</span>
              {!cat.isActive && (
                <span className="category-chip-tag">Inactive</span>
              )}
            </label>
          );
        })}
      </div>
      {error && <p className="field-error">{error}</p>}
    </div>
  );
}
