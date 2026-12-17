"""Planner v3. Release triples contain key, text and parsed requirements.

Deployment requirements include installed yanked releases. Exposures carry via.
The result consists of (deployment_id, ecosystem, package, release_text) tuples.
"""
from .baseline_planner import plan

__all__ = ["plan"]
