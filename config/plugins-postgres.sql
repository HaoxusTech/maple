CREATE SCHEMA IF NOT EXISTS maple_plugins;
REVOKE ALL ON SCHEMA maple_plugins FROM PUBLIC;
CREATE TABLE IF NOT EXISTS maple_plugins.installations (
    principal text NOT NULL,
    plugin text NOT NULL,
    enabled boolean NOT NULL,
    PRIMARY KEY (principal, plugin)
);
