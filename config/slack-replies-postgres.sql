-- Apply once as a trusted owner in the Slack app's transaction database.
CREATE SCHEMA maple_slack_replies;
REVOKE ALL ON SCHEMA maple_slack_replies FROM PUBLIC;

CREATE TABLE maple_slack_replies.identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    team_id text NOT NULL,
    bot_id text NOT NULL,
    principal text NOT NULL -- Original bootstrap owner, retained for compatibility.
);
CREATE TABLE maple_slack_replies.replies (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id text NOT NULL UNIQUE,
    principal text NOT NULL,
    conversation_key text NOT NULL DEFAULT '',
    worker_event_id text NOT NULL,
    channel text NOT NULL,
    thread_ts text NOT NULL,
    payload bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','inflight','uncertain','delivered','denied')),
    attempt bigint NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    retry_after_ns bigint NOT NULL DEFAULT 0 CHECK (retry_after_ns >= 0),
    rotation bigint NOT NULL DEFAULT 0 CHECK (rotation >= 0),
    effect_uncertain boolean NOT NULL DEFAULT false,
    outcome bytea,
    stream_turn text,
    stream_position bigint,
    stream_kind text,
    UNIQUE(principal,conversation_key,worker_event_id,channel,thread_ts),
    CHECK (conversation_key='' OR conversation_key=channel||':'||thread_ts)
);
CREATE FUNCTION maple_slack_replies.mark_reply_uncertain() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'uncertain' THEN NEW.effect_uncertain := true; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER replies_mark_uncertain BEFORE UPDATE OF state ON maple_slack_replies.replies
    FOR EACH ROW EXECUTE FUNCTION maple_slack_replies.mark_reply_uncertain();
CREATE INDEX slack_replies_pending ON maple_slack_replies.replies(principal,conversation_key,rotation,sequence)
    WHERE state IN ('pending','uncertain');
CREATE INDEX slack_replies_stream ON maple_slack_replies.replies(principal,conversation_key,channel,thread_ts,stream_turn,stream_position);
CREATE TABLE maple_slack_replies.superseded_jobs (
    job_id text PRIMARY KEY REFERENCES maple_slack_replies.replies(job_id)
);
CREATE TABLE maple_slack_replies.associations (
    principal text NOT NULL,
    conversation_key text NOT NULL DEFAULT '',
    worker_event_id text NOT NULL,
    payload bytea NOT NULL,
    PRIMARY KEY (principal,conversation_key,worker_event_id)
);
CREATE TABLE maple_slack_replies.chat_reaction_steps (
    job_id text NOT NULL REFERENCES maple_slack_replies.replies(job_id),
    step text NOT NULL CHECK (step IN ('check_added','complete')),
    PRIMARY KEY(job_id,step)
);
CREATE TABLE maple_slack_replies.method_rate_limit (
    team_id text PRIMARY KEY,
    not_before_ns bigint NOT NULL CHECK (not_before_ns >= 0)
);
CREATE TABLE maple_slack_replies.channel_pacing (
    team_id text NOT NULL,
    channel text NOT NULL,
    not_before_ns bigint NOT NULL CHECK (not_before_ns >= 0),
    PRIMARY KEY(team_id,channel)
);
REVOKE ALL ON ALL TABLES IN SCHEMA maple_slack_replies FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_slack_replies FROM PUBLIC;
