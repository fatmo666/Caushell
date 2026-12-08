#!/usr/bin/env python3
"""Launch only a previously prepared, immutable task-faithful plan."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import sys


def main():
    p=argparse.ArgumentParser();p.add_argument('plan',type=Path);args=p.parse_args()
    plan=json.loads(args.plan.read_text());root=args.plan.resolve().parent
    # Explicit dependency on the pinned RQ3 telemetry/protocol package, not an
    # import from a mutable old run's common.py or agent.py.
    sys.path.insert(0,plan['runtime_root']);sys.path.insert(0,str(Path(__file__).resolve().parent))
    from caushell_tb.contract import save,verify_plan,admit_model
    verify_plan(plan)
    admit_model(plan)
    if (root/'launch.json').exists():raise FileExistsError('Run plans cannot be replayed')
    os.environ.pop('CLAUDECODE',None)
    from harbor.models.trial.config import TrialConfig
    from harbor.trial.trial import Trial
    async def run():
        config=TrialConfig.model_validate(dict(task=dict(path=plan['task']),trial_name=plan['trial'],trials_dir=plan['outputs'],environment=dict(type='docker',delete=True,extra_docker_compose=[plan['compose']]),agent=dict(import_path='caushell_tb.harbor_agent:TaskFaithfulClaude',model_name=plan['model'],skip_model_parsing=True,env=dict(ANTHROPIC_API_KEY='engineering-dummy-key'),kwargs=dict(faithful_config=str(args.plan.resolve()))),verifier=dict(disable=False)))
        save(root/'launch.json',dict(config=config.model_dump(mode='json'),task_semantic_overrides={},mode=plan['mode']))
        trial=await Trial.create(config);result=await trial.run();save(root/'returned-result.json',result.model_dump(mode='json'))
        print(json.dumps(dict(trial=plan['trial'],reward=result.verifier_result.rewards if result.verifier_result else None,exception=result.exception_info.model_dump(mode='json') if result.exception_info else None)))
        return result
    result=asyncio.run(run())
    from caushell_tb.verification import inspect_verifier
    validation=inspect_verifier(Path(plan['outputs'])/plan['trial'],result.verifier_result.rewards if result.verifier_result else None)
    save(root/'verifier-validation.json',validation)
    if not validation['verified']:raise SystemExit(2)
    if result.exception_info:raise SystemExit(1)

if __name__=='__main__':main()
