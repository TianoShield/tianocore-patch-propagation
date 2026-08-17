"""Renderers that consume the structured report."""

from tianoshield_propagate.render.advisory import render_advisories, render_advisory
from tianoshield_propagate.render.markdown import render_markdown
from tianoshield_propagate.render.table import render_table

__all__ = ["render_advisories", "render_advisory", "render_markdown", "render_table"]
