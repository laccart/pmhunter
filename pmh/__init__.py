"""
pmhunter - postMessage vulnerability hunting framework.

Discovery -> static analysis -> exploitability triage -> PoC generation ->
live browser confirmation -> report.
"""

__version__ = "1.1.0"
__tool__ = "pmhunter"

BANNER = r"""
                 _                 _
  _ __  _ __ ___ | |__  _   _ _ __ | |_ ___ _ __
 | '_ \| '_ ` _ \| '_ \| | | | '_ \| __/ _ \ '__|
 | |_) | | | | | | | | | |_| | | | | ||  __/ |
 | .__/|_| |_| |_|_| |_|\__,_|_| |_|\__\___|_|
 |_|      postMessage vulnerability hunter v{ver}
          discover . analyse . weaponise . confirm
          by Laccart
"""
