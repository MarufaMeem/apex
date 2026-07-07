"""Root API router — mounts all sub-routers."""

from fastapi import APIRouter

from app.api.routes import auth, audit, credentials, policies, privacy, sd, system, trust, verification, zkp

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(auth.router)
api_router.include_router(credentials.router)
api_router.include_router(verification.router)
api_router.include_router(policies.router)
api_router.include_router(trust.router)
api_router.include_router(privacy.router)
api_router.include_router(audit.router)
api_router.include_router(zkp.router)
api_router.include_router(sd.router)
api_router.include_router(system.router)
