"""Web server of the simulator: JSON API under /api and the single-page UI at /."""
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from dic.util import to_jsonable
from simulator import scenarios
from simulator.inspector import Inspector
from simulator.network import IDENTITIES, SimNetwork

STATIC = Path(__file__).parent / "static"


class IncidentBody(BaseModel):
    domain: str = "EDGE"
    incident_id: str | None = None
    incident_type: str = "CYBER"
    severity: int = Field(7, ge=0, le=10)
    device: str | None = None
    vector: dict = {}
    evidence: list = []
    detected_ago: int = 5
    register_device: bool = True
    auto_correlate: bool = True
    affected: list[str] | None = None
    confidence: str = "HIGH"


class CorrelationBody(BaseModel):
    incident_id: str
    affected: list[str] | None = None
    confidence: str = "HIGH"


class OnlineBody(BaseModel):
    online: bool


class FaultBody(BaseModel):
    vote_override: str | None = None
    tamper_attempts: list[int] = []
    recovery_score: float = 0.97
    paused_kinds: list[str] = []
    auto: bool = True


class GovernanceBody(BaseModel):
    commit: int | None = Field(None, gt=0)
    reveal: int | None = Field(None, gt=0)
    execution_window: int | None = Field(None, gt=0)
    recovery_window: int | None = Field(None, gt=0)
    quorum_bps: int | None = Field(None, gt=0, le=10000)


class ScenarioBody(BaseModel):
    domain: str = "EDGE"


class RecoveryBody(BaseModel):
    domain: str
    device: str


class IncidentRefBody(BaseModel):
    incident_id: str


def create_app(net: SimNetwork) -> FastAPI:
    app = FastAPI(title="BFICF Besu Simulator")
    view = Inspector(net)

    def safe(fn):
        try:
            return to_jsonable(fn())
        except HTTPException:
            raise
        except (ValueError, LookupError) as exc:
            raise HTTPException(404 if isinstance(exc, LookupError) else 400, str(exc))
        except Exception as exc:                       # noqa: BLE001 - reported to the UI, never fatal
            reason = getattr(exc, "reason", None) or str(exc)
            raise HTTPException(409, f"{type(exc).__name__}: {reason}")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    # ----- reads
    @app.get("/api/overview")
    def overview():
        return safe(view.overview)

    @app.get("/api/incidents")
    def incidents():
        return safe(view.incidents)

    @app.get("/api/incident/{ref}")
    def incident(ref: str):
        return safe(lambda: view.incident(ref))

    @app.get("/api/timeline")
    def timeline(incident: str | None = None):
        return safe(lambda: view.timeline(incident))

    @app.get("/api/artifacts/{ref}")
    def artifacts(ref: str):
        return safe(lambda: view.artifacts(ref))

    @app.get("/api/store/{domain}")
    def store(domain: str, table: str = "audit_log"):
        if domain not in IDENTITIES:
            raise HTTPException(404, "unknown domain")
        return safe(lambda: view.store(domain, table))

    @app.get("/api/files")
    def files():
        return safe(view.files)

    @app.get("/api/blocks")
    def blocks(n: int = 12):
        return safe(lambda: view.blocks(min(n, 40)))

    @app.get("/api/scenarios")
    def scenario_list():
        return [{"name": k, "title": v[0], "description": v[1]} for k, v in scenarios.SCENARIOS.items()]

    # ----- actions
    @app.post("/api/node/{name}/online")
    def node_online(name: str, body: OnlineBody):
        if name not in IDENTITIES:
            raise HTTPException(404, "unknown node")
        return safe(lambda: net.set_online(name, body.online) or {"online": body.online})

    @app.post("/api/node/{name}/faults")
    def node_faults(name: str, body: FaultBody):
        if name not in IDENTITIES:
            raise HTTPException(404, "unknown node")
        return safe(lambda: net.set_faults(name, **body.model_dump()))

    @app.post("/api/reset")
    def reset():
        return safe(lambda: net.reset_faults() or {"ok": True})

    @app.post("/api/incident")
    def inject(body: IncidentBody):
        return safe(lambda: net.inject_incident(
            body.domain, body.incident_id, body.incident_type, body.severity, body.device, body.vector,
            body.evidence, body.detected_ago, body.register_device, body.auto_correlate, body.affected, body.confidence))

    @app.post("/api/correlation")
    def correlation(body: CorrelationBody):
        return safe(lambda: net.correlate(body.incident_id, body.affected, body.confidence))

    @app.post("/api/governance")
    def governance(body: GovernanceBody):
        return safe(lambda: net.set_governance(body.commit, body.reveal, body.execution_window,
                                               body.recovery_window, body.quorum_bps))

    @app.post("/api/scenario/{name}")
    def scenario(name: str, body: ScenarioBody):
        return safe(lambda: scenarios.run(net, name, body.domain))

    @app.post("/api/recovery")
    def recovery(body: RecoveryBody):
        return safe(lambda: net.start_recovery(body.domain, body.device))

    @app.post("/api/admin/reopen")
    def reopen(body: IncidentRefBody):
        from gateway import incidents as gw
        return safe(lambda: gw.reopen_incident(net.c("SECAUTH").client, body.incident_id))

    return app
