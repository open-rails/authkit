-- Flush a transaction's event-log rows in linear time: later per-row trigger
-- firings for rows already flushed return at once, and the transaction's events
-- append in one statement (helpers eventlog schema version 3).
DO $migration$
BEGIN
 EXECUTE replace($helpers$
CREATE OR REPLACE FUNCTION "__authkit_eventlog_schema__".eventlog_flush() RETURNS trigger LANGUAGE plpgsql SET search_path TO pg_catalog,pg_temp AS $fn$
DECLARE
 s record; flushed_setting text := 'helpers.eventlog_flushed_' || TG_RELID; flushed_through bigint;
BEGIN
 -- The first firing flushed every pending row up to this ordinal in this transaction.
 IF NEW.ordinal <= coalesce(nullif(current_setting(flushed_setting,true),'')::bigint,0) THEN
  RETURN NULL;
 END IF;
 -- Every scope touched by this transaction is known before taking any locks.
 FOR s IN SELECT DISTINCT source,scope FROM "__authkit_eventlog_schema__".eventlog_pending
          WHERE transaction_id=pg_current_xact_id() ORDER BY source,scope
 LOOP
  INSERT INTO "__authkit_eventlog_schema__".eventlog_streams(source,scope) VALUES(s.source,s.scope) ON CONFLICT DO NOTHING;
  PERFORM 1 FROM "__authkit_eventlog_schema__".eventlog_streams WHERE source=s.source AND scope=s.scope FOR UPDATE;
  PERFORM pg_notify(TG_TABLE_SCHEMA || '.eventlog', s.source || ' ' || s.scope);
 END LOOP;
 -- An ID records one fact: a retained or same-transaction copy must match it exactly.
 IF EXISTS(SELECT 1 FROM "__authkit_eventlog_schema__".eventlog_pending p JOIN "__authkit_eventlog_schema__".eventlog_events e USING(source,scope,id)
     WHERE p.transaction_id=pg_current_xact_id()
     AND (p.event_source,p.event_type,p.version,p.occurred_at,p.subject_type,p.subject_id,p.data)
      IS DISTINCT FROM (e.event_source,e.event_type,e.version,e.occurred_at,e.subject_type,e.subject_id,e.data))
  OR EXISTS(SELECT 1 FROM "__authkit_eventlog_schema__".eventlog_pending WHERE transaction_id=pg_current_xact_id() GROUP BY source,scope,id
     HAVING count(DISTINCT (event_source,event_type,version,occurred_at,subject_type,subject_id,data))>1) THEN
  RAISE EXCEPTION 'event ID already records a different fact' USING ERRCODE='23505';
 END IF;
 -- The first copy of each new ID appends; positions follow ordinal order per stream and
 -- recorded_at never goes back.
 WITH fresh AS (
  SELECT DISTINCT ON (p.source,p.scope,p.id) p.* FROM "__authkit_eventlog_schema__".eventlog_pending p
  LEFT JOIN "__authkit_eventlog_schema__".eventlog_events e USING(source,scope,id)
  WHERE p.transaction_id=pg_current_xact_id() AND e.id IS NULL
  ORDER BY p.source,p.scope,p.id,p.ordinal
 ), stamped AS MATERIALIZED (
  SELECT fresh.*,clock_timestamp() AS stamp FROM fresh
 ), appended AS (
  INSERT INTO "__authkit_eventlog_schema__".eventlog_events(source,scope,position,id,boundary,event_source,event_type,version,occurred_at,recorded_at,subject_type,subject_id,data)
  SELECT p.source,p.scope,st.position+row_number() OVER w,p.id,coalesce(p.boundary,p.id),p.event_source,p.event_type,p.version,
   p.occurred_at,greatest(st.recorded_at,max(p.stamp) OVER w),p.subject_type,p.subject_id,p.data
  FROM stamped p JOIN "__authkit_eventlog_schema__".eventlog_streams st USING(source,scope)
  WINDOW w AS (PARTITION BY p.source,p.scope ORDER BY p.ordinal ROWS UNBOUNDED PRECEDING)
  RETURNING source,scope,position,boundary,recorded_at
 ), heads AS (
  SELECT DISTINCT ON (source,scope) * FROM appended ORDER BY source,scope,position DESC
 )
 UPDATE "__authkit_eventlog_schema__".eventlog_streams st SET position=h.position,head_id=h.boundary,recorded_at=h.recorded_at
 FROM heads h WHERE st.source=h.source AND st.scope=h.scope;
 WITH deleted AS (DELETE FROM "__authkit_eventlog_schema__".eventlog_pending WHERE transaction_id=pg_current_xact_id() RETURNING ordinal)
 SELECT max(ordinal) INTO flushed_through FROM deleted;
 PERFORM set_config(flushed_setting,flushed_through::text,true);
 RETURN NULL;
END $fn$;
$helpers$, '"__authkit_eventlog_schema__"', quote_ident(current_schema()));
END
$migration$;
