-- Apply as a schema owner. The gateway must use a separate read-only role.
CREATE TABLE tenint_migrations (version integer PRIMARY KEY);
CREATE TABLE memberships (
  issuer text NOT NULL, subject text NOT NULL, tenant text NOT NULL,
  role text NOT NULL, ceiling text NOT NULL CHECK (ceiling IN ('own','tenant')),
  active boolean NOT NULL DEFAULT true,
  PRIMARY KEY (issuer,subject,tenant)
);
CREATE TABLE tickets (
  tenant text NOT NULL, id text NOT NULL, requester text NOT NULL,
  subject text NOT NULL, status text NOT NULL, description text NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (tenant,id)
);
CREATE INDEX tickets_requester_recent ON tickets (tenant,requester,created_at DESC);
CREATE TABLE replies (
  tenant text NOT NULL, ticket_id text NOT NULL, id text NOT NULL,
  public boolean NOT NULL, body text NOT NULL, created_at timestamptz NOT NULL,
  PRIMARY KEY (tenant,id),
  FOREIGN KEY (tenant,ticket_id) REFERENCES tickets (tenant,id)
);
CREATE INDEX replies_ticket_recent ON replies (tenant,ticket_id,created_at DESC);
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tickets FORCE ROW LEVEL SECURITY;
ALTER TABLE replies ENABLE ROW LEVEL SECURITY;
ALTER TABLE replies FORCE ROW LEVEL SECURITY;
CREATE POLICY membership_read ON memberships FOR SELECT USING (
  issuer = current_setting('tenint.issuer',true) AND
  subject = current_setting('tenint.subject',true) AND
  tenant = current_setting('tenint.tenant',true)
);
CREATE POLICY ticket_read ON tickets FOR SELECT USING (
  tenant = current_setting('tenint.tenant',true) AND
  current_setting('tenint.visibility',true) IN ('own','tenant') AND
  (current_setting('tenint.visibility',true) = 'tenant' OR requester = current_setting('tenint.subject',true))
);
CREATE POLICY reply_read ON replies FOR SELECT USING (
  tenant = current_setting('tenint.tenant',true) AND public = true AND
  EXISTS (SELECT 1 FROM tickets WHERE tickets.tenant = replies.tenant AND tickets.id = replies.ticket_id)
);
INSERT INTO tenint_migrations VALUES (1);
