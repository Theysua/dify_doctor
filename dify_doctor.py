#!/usr/bin/env python3
"""
Thin entry point — all logic lives in dify_brain/.

This file re-exports everything from dify_brain so that:
  - bin/dify-brain can exec this file directly (calls main())
  - scripts that do `import dify_doctor; dify_doctor.foo()` still work
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dify_brain.util import *      # noqa: F401,F403
from dify_brain.observe import *   # noqa: F401,F403
from dify_brain.replay import *    # noqa: F401,F403
from dify_brain.proof import *     # noqa: F401,F403
from dify_brain.policy import *    # noqa: F401,F403
from dify_brain.executor import *  # noqa: F401,F403
from dify_brain.serve import *     # noqa: F401,F403

if __name__ == "__main__":
    main()
