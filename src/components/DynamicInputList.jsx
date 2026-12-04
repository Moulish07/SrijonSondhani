import { Plus, X } from 'lucide-react';

/**
 * Reusable dynamic multi-entry input list with "+" add and individual remove controls.
 */
export function DynamicInputList({
  idPrefix,
  label,
  hint,
  items,
  onChange,
  placeholder,
  addLabel,
  multiline = false,
  inputType = 'text',
  error,
}) {
  function handleItemChange(index, value) {
    const next = [...items];
    next[index] = value;
    onChange(next);
  }

  function handleAdd() {
    onChange([...items, '']);
  }

  function handleRemove(index) {
    const next = items.filter((_, idx) => idx !== index);
    onChange(next);
  }

  return (
    <div className="field-group">
      <div className="field-label">{label}</div>
      {hint && <p className="field-hint">{hint}</p>}

      <div className="dynamic-list">
        {items.map((value, index) => {
          const inputId = `${idPrefix}-${index}`;
          return (
            <div className="dynamic-row" key={inputId}>
              {multiline ? (
                <textarea
                  id={inputId}
                  className={`text-area dynamic-row-input ${error ? 'has-error' : ''}`}
                  value={value}
                  placeholder={placeholder}
                  rows={2}
                  onChange={(e) => handleItemChange(index, e.target.value)}
                />
              ) : (
                <input
                  id={inputId}
                  type={inputType}
                  className={`text-input dynamic-row-input ${error ? 'has-error' : ''}`}
                  value={value}
                  placeholder={placeholder}
                  onChange={(e) => handleItemChange(index, e.target.value)}
                />
              )}

              <button
                type="button"
                className="btn btn-icon"
                onClick={() => handleRemove(index)}
                aria-label={`Remove ${label} entry ${index + 1}`}
                title="Remove entry"
              >
                <X size={16} />
              </button>
            </div>
          );
        })}

        <div>
          <button
            type="button"
            className="btn btn-subtle btn-sm"
            onClick={handleAdd}
          >
            <Plus size={15} />
            {addLabel}
          </button>
        </div>
      </div>

      {error && <p className="field-error">{error}</p>}
    </div>
  );
}
