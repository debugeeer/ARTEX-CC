-- A random id for this database. A data directory records the id of the
-- database its traffic was recorded with, so that traffic is not deleted by
-- what another database cites. A dump and restore keeps it.
CREATE TABLE IF NOT EXISTS database_id (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    id        UUID NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO database_id DEFAULT VALUES ON CONFLICT DO NOTHING;
