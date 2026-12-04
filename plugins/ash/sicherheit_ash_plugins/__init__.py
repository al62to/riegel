# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""ASH-Plugins: Betterleaks und OSV-Scanner.

Einbinden mit ``ash scan --ash-plugin-modules sicherheit_ash_plugins``.
"""

from sicherheit_ash_plugins.betterleaks_scanner import BetterleaksScanner
from sicherheit_ash_plugins.osv_scanner import OsvScanner

ASH_SCANNERS = [BetterleaksScanner, OsvScanner]
