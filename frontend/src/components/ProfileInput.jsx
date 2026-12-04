
import { Link2, Trash2 } from 'lucide-react'

function ProfileInput({
  index,
  value,
  onChange,
  onRemove,
  canRemove,
}) {
  return (
    <div className="profile-input-group">
      <label htmlFor={`profile-${index}`}>
        Profile URL {index + 1}
      </label>

      <div className="profile-input-row">
        <div className="input-wrapper">
          <Link2 size={19} />

          <input
            id={`profile-${index}`}
            type="url"
            placeholder="https://github.com/username"
            value={value}
            onChange={(event) =>
              onChange(event.target.value)
            }
          />
        </div>

        <button
          type="button"
          className="remove-profile-btn"
          onClick={onRemove}
          disabled={!canRemove}
          aria-label={`Remove profile ${index + 1}`}
          title="Remove profile"
        >
          <Trash2 size={19} />
        </button>
      </div>
    </div>
  )
}

export default ProfileInput

