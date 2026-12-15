"""Investigator-built FastAPI reference, not an independently selected application.

The purpose is to falsify claims that a local lossy projection can always
preserve authorized future operations; it is NOT a newly discovered defect.
"""
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

class Reservation(BaseModel):
    units: int

class Ledger:
    def __init__(self, quota: int):
        self.quota = quota             # private, never in member export
        self.reserved = 0             # public
        self.label = 'open'          # public

    def status(self):
        return {'reserved': self.reserved, 'label': self.label}

    def reserve(self, units: int):
        if units < 1:
            raise ValueError('units must be >= 1')
        if self.quota >= units:
            self.quota -= units
            self.reserved += units
            return {'ok': True, 'reserved': self.reserved}
        return {'ok': False, 'reserved': self.reserved}

    def quota_value(self):
        return {'quota': self.quota}


def create_app(quota: int):
    ledger = Ledger(quota)
    app = FastAPI()

    @app.get('/status')
    def status():
        return ledger.status()

    @app.post('/reserve')
    def reserve(request: Reservation, x_role: str = Header(default='guest')):
        if x_role not in ('member', 'admin'):
            raise HTTPException(status_code=403, detail='reserve forbidden')
        return ledger.reserve(request.units)

    @app.get('/quota')
    def quota(x_role: str = Header(default='guest')):
        if x_role != 'admin':
            raise HTTPException(status_code=403, detail='quota forbidden')
        return ledger.quota_value()

    return app, ledger
