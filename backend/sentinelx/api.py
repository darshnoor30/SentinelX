from contextlib import asynccontextmanager
import asyncio
import logging
import anyio
import hashlib
import hmac
import os
import threading
import time
from collections import defaultdict, deque
from typing import Literal
from uuid import uuid4
from fastapi import FastAPI, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from .models import Evidence, Incident, Audit, Rule, RuleVersion, Run, Feedback
from .store import Store, digest, now, CapacityExceeded
from .runtime import configuration, bind_tenant, secret
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .detection import detect, investigate, answer
from .lab import BASELINE, regression, run_lab
from .authentication import Principal, Credentials, create_account, login, resolve, revoke
from .context import ContextInput, save_artifact, artifacts, enrich_assessment
from .intelligence import Indicator, enrich
from .workflow import Transition, transition
from .validation import run_extended, benchmark
from .rules import detect_all, catalog
from .models import Account, LoginSession, Artifact
from .adapters import ADAPTERS
from .assistant import assist
from .checkpoints import sign_checkpoint
from .governance import active_rule, enabled_rules, activate
from .processing import process_pending, status as processing_status


class Question(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


class Decision(BaseModel):
    decision: Literal["confirmed_threat", "false_positive", "benign", "needs_investigation"]
    reason: str = Field(min_length=5, max_length=2000)


class RuleApproval(BaseModel):
    reason: str = Field(min_length=10, max_length=2000)


class RuleSettings(BaseModel):
    disabled: list[str] = Field(max_length=9)
    reason: str = Field(min_length=10, max_length=2000)


def create_app(store=None, tokens=None):
    database_url=secret('DATABASE_URL') or 'sqlite:///sentinelx.db'
    if store is not None:
        database_url=store.engine.url.render_as_string(hide_password=False)
    if tokens is None:
        tokens = {} if os.environ.get("SX_BOOTSTRAP_TOKENS", "true").lower() == "false" else {role: os.environ.get("SX_" + role.upper() + "_TOKEN", "") for role in ("viewer", "analyst", "admin")}
    runtime=configuration(database_url,tokens)
    store = store or Store(database_url)
    store.max_events,store.max_pending=runtime.max_events,runtime.max_pending
    if runtime.production:
        bind_tenant(store,runtime.tenant)
    if tokens and (set(tokens) != {"viewer", "analyst", "admin"} or any(len(token) < 32 for token in tokens.values()) or len(set(tokens.values())) != len(tokens)):
        raise RuntimeError("Configure distinct random tokens of at least 32 characters for every role")
    if not tokens:
        with Session(store.engine) as session:
            if not session.scalar(select(Account).where(Account.role == "admin", Account.disabled == False)):
                raise RuntimeError("Create an administrator through the local CLI before disabling bootstrap tokens")
    worker_health = {"last_error": None}

    @asynccontextmanager
    async def lifespan(app):
        async def worker():
            while True:
                try:
                    state = await anyio.to_thread.run_sync(lambda: processing_status(store))
                    if state['pending_events'] or state['configuration_pending']:
                        await anyio.to_thread.run_sync(lambda: process_pending(store))
                    from .datasets import process_batch
                    from .experiments import process_job
                    for _ in range(4):
                        if not await anyio.to_thread.run_sync(lambda: process_batch(store)):break
                    await anyio.to_thread.run_sync(lambda: process_job(store))
                    worker_health['last_error'] = None
                except Exception:
                    worker_health['last_error'] = 'Processing failed; pending evidence retained for retry'
                    logging.getLogger(__name__).error('Detection batch failed; cursor not acknowledged')
                await asyncio.sleep(2)
        task = asyncio.create_task(worker()) if os.environ.get('SX_PROCESSOR_ENABLED', 'true').lower() != 'false' else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

    app = FastAPI(title="SentinelX", version="1.0.0", docs_url=None if runtime.production else "/docs", openapi_url=None if runtime.production else "/openapi.json", redoc_url=None, lifespan=lifespan)
    app.state.store = store
    app.state.runtime = runtime
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=list(runtime.allowed_hosts))
    password_slots=threading.BoundedSemaphore(2)
    upload_slots=threading.BoundedSemaphore(2)
    buckets, login_attempts, rate_lock = defaultdict(deque), defaultdict(deque), threading.Lock()

    @app.middleware("http")
    async def security(request, call_next):
        # Per-peer local development limit. A deployment needs shared gateway enforcement.
        request_id=uuid4().hex
        started=time.monotonic()
        # Public deployments intentionally share an aggregate budget per instance.
        peer = 'instance' if runtime.production else (request.client.host if request.client else 'unknown')
        with rate_lock:
            timestamp = time.monotonic()
            bucket = buckets[peer]
            while bucket and timestamp - bucket[0] > 60:
                bucket.popleft()
            limited = len(bucket) >= 120
            if not limited:
                bucket.append(timestamp)
        if limited:
            return JSONResponse({"detail": "Rate limit exceeded"}, 429, headers={"Retry-After": "60"})
        # Large raw uploads are authenticated before buffering and separately bounded.
        is_upload=request.method=='POST' and request.url.path.startswith('/api/v1/datasets/') and request.url.path.endswith('/files')
        maximum=10*1024*1024 if is_upload else 65536
        if is_upload:
            try:
                principal=await anyio.to_thread.run_sync(lambda:auth(request,request.headers.get('authorization','')))
                if principal.role not in {'analyst','admin'}:return JSONResponse({'detail':'Insufficient role'},403)
            except HTTPException as error:return JSONResponse({'detail':error.detail},error.status_code)
            if not upload_slots.acquire(blocking=False):return JSONResponse({'detail':'Upload slots busy'},503)
        # Bound all request bodies before FastAPI parses JSON.
        body = bytearray()
        body_ready = False
        try:
            with anyio.fail_after(10):
                async for chunk in request.stream():
                    if len(body)+len(chunk)>maximum:
                        return JSONResponse({"detail":"Request body exceeds allowed limit"},413)
                    body.extend(chunk)
            body_ready = True
        except TimeoutError:
            return JSONResponse({"detail":"Request body timeout"},408)
        finally:
            if is_upload and not body_ready:upload_slots.release()
        request._body = bytes(body)
        try:
            response = await call_next(request)
        except Exception:
            logging.getLogger(__name__).error('request_failed id=%s method=%s',request_id,request.method)
            response=JSONResponse({'detail':'Internal error','request_id':request_id},500)
        finally:
            if is_upload:upload_slots.release()
        response.headers['X-Request-ID']=request_id
        logging.getLogger(__name__).info('request_complete id=%s status=%s duration_ms=%.1f',request_id,response.status_code,(time.monotonic()-started)*1000)
        response.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
        return response

    def check_subject(request, username):
        if runtime.production:
            from .identity import matches
            if len(request.headers.getlist('x-forwarded-user')) != 1 or not matches(store,username,os.environ.get('SX_OIDC_ISSUER',''),request.headers.get('x-forwarded-user',''),runtime.tenant):
                raise HTTPException(403, 'SSO subject is not bound to this application account')

    def auth(request: Request, authorization: str = Header(default="")):
        candidate = authorization.removeprefix("Bearer ") if authorization.startswith("Bearer ") else ""
        for role, token in tokens.items():
            if hmac.compare_digest(candidate.encode(), token.encode()):
                check_subject(request,"bootstrap:" + role)
                return Principal("bootstrap:" + role, role)
        principal = resolve(store, candidate) if candidate else None
        if principal:
            check_subject(request,principal)
            return principal
        raise HTTPException(401, "Valid bearer token required")

    def permission(minimum):
        def required(role=Depends(auth)):
            if {"viewer": 0, "analyst": 1, "admin": 2}[role.role] < {"viewer": 0, "analyst": 1, "admin": 2}[minimum]:
                raise HTTPException(403, "Insufficient role")
            return role
        return required

    def get_incident(iid):
        with Session(store.engine) as session:
            row = session.get(Incident, iid)
            if not row:
                raise HTTPException(404, "Incident not found")
            return enrich(enrich_assessment(row.assessment, artifacts(store, "context")), artifacts(store, "indicator"))

    @app.get("/health")
    def health():
        with Session(store.engine) as session:
            session.execute(select(1))
        return {"status": "ok", "mode": "reference implementation"}

    @app.get('/ready')
    def ready():
        try:
            state=processing_status(store)
            with Session(store.engine) as session:
                total=session.scalar(select(func.count()).select_from(Evidence))
            usable=not worker_health['last_error'] and state['pending_events']<runtime.max_pending and total<runtime.max_events
            return JSONResponse({'status':'ready' if usable else 'degraded'},200 if usable else 503)
        except Exception:
            return JSONResponse({'status':'unavailable'},503)

    @app.get("/api/v1/overview")
    def overview(offset: int = 0, limit: int = 25, sort: Literal["newest", "risk"] = "newest",
                 scope: Literal["all", "production", "lab"] = "all", role=Depends(auth)):
        if offset < 0 or not 1 <= limit <= 100:
            raise HTTPException(422, "Invalid page")
        with Session(store.engine) as session:
            counts = {name: session.scalar(select(func.count()).select_from(model)) for name, model in (("events", Evidence), ("incidents", Incident), ("runs", Run))}
            query = select(Incident)
            if scope == 'production':
                query = query.where(Incident.namespace == 'production')
            elif scope == 'lab':
                query = query.where(Incident.namespace.like('lab:%'))
            total = session.scalar(select(func.count()).select_from(query.subquery()))
            event_time = Incident.assessment['finding']['detected_event_at'].as_string()
            risk = Incident.assessment['risk']['score'].as_integer()
            ordering = (risk.desc(), event_time.desc(), Incident.id) if sort == 'risk' else (event_time.desc(), Incident.id)
            incidents = session.scalars(query.order_by(*ordering).offset(offset).limit(limit)).all()
            runs = session.scalars(select(Run).order_by(Run.report['created_at'].as_string().desc(), Run.id).limit(20)).all()
            contexts, indicators = artifacts(store, 'context'), artifacts(store, 'indicator')
            permitted, current = enabled_rules(store), active_rule(store)
            return {"counts": counts, "incidents": [enrich(enrich_assessment(r.assessment, contexts), indicators) for r in incidents],
                    "runs": [r.report for r in runs], "rule": current.model_dump(), "role": role.role, "identity": str(role),
                    "rule_catalog": [{**r, "enabled": r['id'] in permitted,
                        "active_config": current.model_dump() if r['id'] == 'SX-AUTH-001' else None} for r in catalog()],
                    "page": {"offset": offset, "limit": limit, "total": total, "sort": sort, "scope": scope, "has_more": offset + limit < total},
                    "processing": {**processing_status(store), **worker_health},
                    "deployment": {"mode": "production" if runtime.production else "development", "organization": runtime.tenant, "lab_enabled": not runtime.production},
                    "intelligence": {"status": "analyst feed" if indicators else "unavailable", "reason": "Source-attributed analyst feed; remote provider not configured"}}

    @app.get("/api/v1/processing")
    def processing(role=Depends(auth)):
        return {**processing_status(store), **worker_health}

    @app.post("/api/v1/events", status_code=201)
    async def ingest(request: Request, role=Depends(permission("analyst"))):
        try:
            result = store.ingest(await request.body(), role)
            return {**result, "analysis": "queued", "processing": processing_status(store)}
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except FileExistsError as exc:
            raise HTTPException(409, str(exc)) from None
        except CapacityExceeded as exc:
            raise HTTPException(503,str(exc),headers={'Retry-After':'30'}) from None

    @app.post("/api/v1/investigate")
    def run_detection(role=Depends(permission("analyst"))):
        try:
            return process_pending(store, str(role), force=True)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.get("/api/v1/evidence/{eid}")
    def evidence(eid: str, role=Depends(auth)):
        with Session(store.engine) as session:
            row = session.get(Evidence, eid)
            if not row:
                from .datasets import evidence as dataset_evidence
                result=dataset_evidence(session,eid)
                if result:return result
                raise HTTPException(404, "Evidence not found")
            return {"envelope": row.envelope, "sha256": row.digest, "raw_base64": row.raw_b64, "audit_sequence": row.audit_sequence}

    @app.get("/api/v1/integrity")
    def integrity(role=Depends(auth)):
        return store.verify()

    @app.get("/api/v1/audit")
    def audit(after: int = 0, limit: int = 50, role=Depends(auth)):
        if not 1 <= limit <= 200 or after < 0:
            raise HTTPException(422, "Invalid page")
        with Session(store.engine) as session:
            rows = session.scalars(select(Audit).where(Audit.sequence > after).order_by(Audit.sequence).limit(limit)).all()
            return [{"sequence": r.sequence, "payload": r.payload, "previous": r.previous, "digest": r.digest} for r in rows]

    @app.post("/api/v1/lab/runs")
    def lab(role=Depends(permission("analyst"))):
        if runtime.production:
            raise HTTPException(403,'Simulation disabled in production')
        return run_lab(store, role)

    @app.post("/api/v1/rules/candidates")
    def candidate(rule: Rule, role=Depends(permission("admin"))):
        if rule.version == BASELINE.version:
            raise HTTPException(409, "Baseline version is immutable")
        report = regression(rule)
        before, after = benchmark(rule=BASELINE), benchmark(rule=rule)
        report["extended_regression"] = {"baseline": before, "candidate": after,
            "regressions": [new["scenario"] for old, new in zip(before["cases"], after["cases"]) if old["passed"] and not new["passed"]]}
        report["promotion_allowed"] = report["promotion_allowed"] and not report["extended_regression"]["regressions"]
        with store.transaction() as (session, head):
            if session.get(RuleVersion, rule.version):
                raise HTTPException(409, "Version already exists")
            session.add(RuleVersion(version=rule.version, config=rule.model_dump(), report=report))
            store.audit(session, head, "rule_regression", role, {"rule": rule.model_dump(), "report_sha256": digest(report)})
        return report

    @app.get("/api/v1/rules/candidates")
    def versions(role=Depends(auth)):
        with Session(store.engine) as session:
            return [{"config": r.config, "report": r.report} for r in session.scalars(select(RuleVersion)).all()]

    @app.post("/api/v1/incidents/{iid}/ask")
    def ask(iid: str, question: Question, role=Depends(auth)):
        result = assist(get_incident(iid), question.question)
        with store.transaction() as (session, head):
            store.audit(session, head, "analyst_answer", role, {"incident": iid, "question_sha256": digest(question.question), "output_sha256": digest(result)})
        return result

    @app.post("/api/v1/incidents/{iid}/feedback")
    def feedback(iid: str, decision: Decision, role=Depends(permission("analyst"))):
        incident = get_incident(iid)
        payload = {**decision.model_dump(), "actor": role, "time": now(), "rule": incident["finding"]["rule"], "evidence": incident["finding"]["evidence"]}
        with store.transaction() as (session, head):
            session.add(Feedback(id=uuid4().hex, incident_id=iid, payload=payload))
            store.audit(session, head, "analyst_feedback", role, payload)
        return {"recorded": True, "rules_modified": False}


    @app.post("/api/v1/auth/login")
    def sign_in(credentials: Credentials, request: Request):
        check_subject(request,credentials.username)
        with rate_lock:
            timestamp = time.monotonic()
            for username in list(login_attempts):
                if not login_attempts[username] or timestamp-login_attempts[username][-1]>900:
                    del login_attempts[username]
            attempts = login_attempts[credentials.username]
            while attempts and timestamp - attempts[0] > 900:
                attempts.popleft()
            if len(attempts) >= 5:
                raise HTTPException(429, "Too many login attempts; retry after fifteen minutes")
            attempts.append(timestamp)
        if not password_slots.acquire(blocking=False):
            raise HTTPException(503,'Authentication busy; retry later',headers={'Retry-After':'5'})
        try:
            result = login(store, credentials)
        finally:
            password_slots.release()
        if not result:
            raise HTTPException(401, "Invalid credentials")
        with rate_lock:
            login_attempts.pop(credentials.username, None)
        return result

    @app.post("/api/v1/auth/logout")
    def sign_out(authorization: str = Header(default=""), role=Depends(auth)):
        revoke(store, authorization.removeprefix("Bearer "), role)
        return {"revoked": True}

    @app.post("/api/v1/accounts")
    def add_account(credentials: Credentials, account_role: Literal["viewer", "analyst", "admin"] = "analyst", role=Depends(permission("admin"))):
        if runtime.production and account_role=='admin':
            raise HTTPException(403,'Production administrator provisioning requires the operator CLI')
        if not password_slots.acquire(blocking=False):
            raise HTTPException(503,'Authentication busy; retry later',headers={'Retry-After':'5'})
        try:
            create_account(store, credentials, account_role, role)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        finally:
            password_slots.release()
        return {"username": credentials.username, "role": account_role}

    @app.post("/api/v1/accounts/{username}/disable")
    def disable_account(username: str, role=Depends(permission("admin"))):
        if username == str(role):
            raise HTTPException(409, "Cannot disable your own account")
        with store.transaction() as (session, head):
            account = session.get(Account, username)
            if not account:
                raise HTTPException(404, "Account not found")
            account.disabled = True
            for login_session in session.scalars(select(LoginSession).where(LoginSession.username == username)):
                session.delete(login_session)
            store.audit(session, head, "account_disabled", role, {"username": username})
        return {"disabled": True}

    @app.get("/api/v1/rules")
    def rule_catalog(role=Depends(auth)):
        permitted = enabled_rules(store)
        return [{**r, "enabled": r["id"] in permitted, "active_config": active_rule(store).model_dump() if r["id"] == "SX-AUTH-001" else None} for r in catalog()]

    @app.post("/api/v1/rules/{version}/activate")
    def activate_candidate(version: str, approval: RuleApproval, role=Depends(permission("admin"))):
        if not store.verify()["valid"]:
            raise HTTPException(409, "Integrity verification failed")
        try:
            return activate(store, version, role, approval.reason)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.post("/api/v1/rules/settings")
    def rule_settings(settings: RuleSettings, role=Depends(permission("admin"))):
        if not set(settings.disabled) <= {r["id"] for r in catalog()}:
            raise HTTPException(422, "Unknown detection identifier")
        return save_artifact(store, "rule-settings", {**settings.model_dump(), "changed_by": str(role), "changed_at": now()}, role, "rule-settings")

    @app.post("/api/v1/lab/extended")
    def extended_lab(role=Depends(permission("analyst"))):
        if runtime.production:
            raise HTTPException(403,'Simulation disabled in production')
        return run_extended(store, role)

    @app.post("/api/v1/events/adapters/{adapter}")
    async def adapter_ingest(adapter: str, request: Request, role=Depends(permission("analyst"))):
        if adapter not in ADAPTERS:
            raise HTTPException(404, "Unsupported adapter")
        try:
            result = store.ingest(await request.body(), role, adapter=adapter)
            return {**result, "analysis": "queued", "processing": processing_status(store)}
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except FileExistsError as exc:
            raise HTTPException(409, str(exc)) from None
        except CapacityExceeded as exc:
            raise HTTPException(503,str(exc),headers={'Retry-After':'30'}) from None

    @app.post("/api/v1/context")
    def add_context(context: ContextInput, role=Depends(permission("analyst"))):
        return save_artifact(store, "context", {**context.model_dump(mode="json"), "attested_by": str(role), "attested_at": now()}, role)

    @app.get("/api/v1/context")
    def list_context(role=Depends(auth)):
        return artifacts(store, "context")

    @app.post("/api/v1/intelligence")
    def add_indicator(indicator: Indicator, role=Depends(permission("analyst"))):
        return save_artifact(store, "indicator", {**indicator.model_dump(mode="json"), "enriched_at": now(), "attested_by": str(role)}, role)

    @app.get("/api/v1/intelligence")
    def list_indicators(role=Depends(auth)):
        return artifacts(store, "indicator")

    @app.get("/api/v1/incidents/{iid}/workflow")
    def get_workflow(iid: str, role=Depends(auth)):
        get_incident(iid)
        with Session(store.engine) as session:
            row = session.get(Artifact, "workflow:" + iid)
            return row.payload if row else {"status": "triage", "history": []}

    @app.post("/api/v1/incidents/{iid}/workflow")
    def change_workflow(iid: str, change: Transition, role=Depends(permission("analyst"))):
        get_incident(iid)
        try:
            return transition(store, iid, change, role)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.post("/api/v1/incidents/{iid}/response-preview")
    def response_preview(iid: str, role=Depends(permission("analyst"))):
        incident = get_incident(iid)
        return save_artifact(store, "response", {"incident_id": iid, "requested_by": str(role), "status": "pending",
            "mode": "dry-run", "action": incident["recommendation"]["action"], "rollback": incident["recommendation"]["rollback"],
            "created_at": now(), "executed": False}, role)

    @app.post("/api/v1/responses/{aid}/approve")
    def approve_preview(aid: str, role=Depends(permission("admin"))):
        with store.transaction() as (session, head):
            record = session.get(Artifact, aid)
            if not record or record.kind != "response":
                raise HTTPException(404, "Response preview not found")
            if record.payload["requested_by"] == str(role):
                raise HTTPException(409, "A different administrator must approve the preview")
            if record.payload["status"] != "pending":
                raise HTTPException(409, "Preview already reviewed")
            payload = {**record.payload, "status": "approved_simulation", "approved_by": str(role), "approved_at": now(), "executed": False}
            record.payload = payload
            store.audit(session, head, "artifact_saved", role, {"id": aid, "kind": "response", "sha256": digest(payload)})
        return payload


    @app.get("/api/v1/events")
    def event_page(after: int = 0, limit: int = 50, role=Depends(auth)):
        if after < 0 or not 1 <= limit <= 200:
            raise HTTPException(422, "Invalid page")
        with Session(store.engine) as session:
            rows = session.scalars(select(Evidence).where(Evidence.audit_sequence > after).order_by(Evidence.audit_sequence).limit(limit)).all()
            return {"items": [{"id": r.id, "event": r.envelope["event"], "simulated": r.envelope["simulated"], "audit_sequence": r.audit_sequence} for r in rows],
                    "next_cursor": rows[-1].audit_sequence if rows else after}

    @app.get("/api/v1/checkpoint")
    def authenticated_checkpoint(role=Depends(permission("admin"))):
        key = secret("SX_CHECKPOINT_KEY")
        if len(key) < 32:
            raise HTTPException(503, "Configure an independent checkpoint signing key")
        verification = store.verify()
        if not verification["valid"]:
            raise HTTPException(409, "Cannot anchor invalid evidence")
        return sign_checkpoint(verification["checkpoint"], key)

    from .research_api import register
    register(app,store,auth,permission)
    return app
