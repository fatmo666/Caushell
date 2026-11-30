"""Load the shared execution-frame protocol beside the benchmark adapter."""
import importlib.util
from pathlib import Path

_path = Path(__file__).resolve().parents[2] / 'execution-frame' / 'observation.py'
_spec = importlib.util.spec_from_file_location('caushell_owned_frame_protocol', _path)
protocol = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(protocol)
