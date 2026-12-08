-- Optional display name and icon URL/data-URI metadata for skills.

ALTER TABLE skills
    ADD COLUMN display_name TEXT,
    ADD COLUMN icon_url TEXT;
