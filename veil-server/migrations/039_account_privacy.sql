-- Existing conversations keep their access policy. These gates apply to new requests.
ALTER TABLE users
  ADD COLUMN direct_policy text NOT NULL DEFAULT 'everyone' CHECK (direct_policy IN ('everyone','friends','nobody')),
  ADD COLUMN circle_policy text NOT NULL DEFAULT 'everyone' CHECK (circle_policy IN ('everyone','friends','nobody')),
  ADD COLUMN accept_friends boolean NOT NULL DEFAULT true,
  ADD COLUMN show_presence boolean NOT NULL DEFAULT true,
  ADD COLUMN privacy_revision bigint NOT NULL DEFAULT 0 CHECK (privacy_revision >= 0);

CREATE TABLE account_security_events (
  sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('linked','login','revoked')),
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX account_security_recent ON account_security_events(user_id, sequence DESC);
