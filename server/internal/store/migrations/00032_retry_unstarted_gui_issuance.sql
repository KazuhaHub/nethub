-- +goose Up
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enqueue_gui_certificate_request(p_request uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE request public.gui_certificate_requests%ROWTYPE; device public.devices%ROWTYPE;
        previous public.gui_certificate_jobs%ROWTYPE; next_generation integer:=1; job_id uuid;
BEGIN
    IF session_user NOT IN ('nethub_authz','nethub_issuer') THEN
        RAISE EXCEPTION 'Certificate queue identity denied' USING ERRCODE='42501';
    END IF;
    SELECT * INTO request FROM public.gui_certificate_requests WHERE id=p_request;
    IF NOT FOUND OR (session_user='nethub_authz' AND request.tenant_id IS DISTINCT FROM
       nullif(current_setting('app.tenant_id',true),'')::uuid) THEN RETURN NULL; END IF;
    SELECT * INTO device FROM public.devices WHERE id=request.device_id AND tenant_id=request.tenant_id FOR UPDATE;
    IF NOT FOUND OR device.revoked OR device.gui_public_key IS DISTINCT FROM request.gui_public_key
       OR device.subdomain<>split_part(request.assigned_host,'.',1) THEN RETURN NULL; END IF;
    -- CSR replay identifies the initial issuance even during a later renewal.
    SELECT g.job_id INTO job_id FROM public.gui_certificate_generations g
      WHERE g.request_id=request.id ORDER BY g.generation LIMIT 1;
    IF FOUND THEN RETURN job_id; END IF;
    SELECT * INTO previous FROM public.gui_certificate_jobs
      WHERE request_id=request.id ORDER BY generation DESC LIMIT 1;
    IF FOUND THEN
        -- Version 2 is the expiry transition straight from the pristine queue.
        -- Leased work may have contacted the CA and requires operator review.
        IF previous.state<>'failed' OR previous.failure_code<>'job_expired'
          OR previous.version<>2 OR previous.generation=2147483647
          OR EXISTS (SELECT FROM public.gui_certificate_progress p WHERE p.job_id=previous.id) THEN
            RETURN previous.id;
        END IF;
        next_generation:=previous.generation+1;
    END IF;
    INSERT INTO public.gui_certificate_jobs(tenant_id,device_id,request_id,generation)
      VALUES(request.tenant_id,request.device_id,request.id,next_generation) RETURNING id INTO job_id;
    PERFORM set_config('app.tenant_id',request.tenant_id::text,true);
    PERFORM public.append_audit(CASE WHEN session_user='nethub_authz' THEN 'device' ELSE 'system' END,
      CASE WHEN session_user='nethub_authz' THEN device.id ELSE NULL END,'device.certificate_queued',device.id,
      jsonb_build_object('request_id',request.id,'job_id',job_id,'generation',next_generation));
    RETURN job_id;
END;
$$;
-- +goose StatementEnd

-- +goose Down
DO $$ BEGIN RAISE EXCEPTION 'Preserve certificate job history; restore a verified backup instead'; END $$;
