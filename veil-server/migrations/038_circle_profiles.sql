-- Display metadata only. Authority stays in conversation_members and the signed epoch chain.
ALTER TABLE conversations
  ADD COLUMN IF NOT EXISTS circle_description TEXT NOT NULL DEFAULT '' CHECK(octet_length(circle_description)<=512),
  ADD COLUMN IF NOT EXISTS circle_avatar SMALLINT NOT NULL DEFAULT 0 CHECK(circle_avatar BETWEEN 0 AND 7),
  ADD COLUMN IF NOT EXISTS circle_profile_version BIGINT NOT NULL DEFAULT 1 CHECK(circle_profile_version>0);
