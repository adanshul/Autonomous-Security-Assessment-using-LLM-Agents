"""Per-episode checkpointing and resume in run_grid."""

from aegis.eval.harness import episode_key, run_grid

GRID = dict(scenario_ids=["priv_esc_iam"], profiles=["aggressive"], taus=[0.4, 0.9],
            seeds=range(3))


def test_resume_skips_done_and_matches_full_run():
    full = run_grid(**GRID)
    saved = []
    part = run_grid(**GRID, on_record=saved.append)
    assert saved == part and len(saved) == 6
    # Simulate a cutoff after 4 episodes, then resume.
    ran = []
    resumed = run_grid(**GRID, done=full[:4], on_record=ran.append)
    assert len(ran) == 2
    assert [episode_key(r) for r in ran] == [episode_key(r) for r in full[4:]]
    assert sorted(map(episode_key, resumed)) == sorted(map(episode_key, full))
    assert ran == full[4:]
