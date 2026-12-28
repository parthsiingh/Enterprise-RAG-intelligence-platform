# Phase 4 research and citation verification

## Method

The integration suite executes authenticated HTTP research and citation requests against isolated temporary SQLite databases. Phase 4 adds nine regression tests covering multi-step planning, exact citation resolution, missing evidence, successful lexical refinement, tenant isolation, invalid requests, resource limits, fabricated or corrupted evidence, source deletion during a workflow and Unicode offsets.

The separate [workflow fixture](../evaluation/phase4_cases.json) specifies six research questions and ten tasks, with expected relevant documents. It uses the same 18 synthetic enterprise sources from the [Phase 3 corpus](../evaluation/phase3_dataset.json). Each case sends a real research request; every emitted citation is then resolved through the authenticated citation endpoint and checked against original bytes, source text and fixture content. The relevance check compares returned source names to predefined task labels. The experiment records full workflow responses, execution traces and per-task checks in [raw results](../evaluation/phase4_results.json).

```powershell
python -m evaluation.run_phase4
```

Fixture version `phase4-workflow-fixture-v1`; SHA-256 `50dc4eb66dc80cd092ae2cd3b747875ca3ab5f4b51b116924dd30ec3ab6a1770`. Corpus SHA-256 `3ce58bc6ac07e668890b758a8b864d4f3084b87ca0369180879dd9419581c6cd`. Workflow version `extractive-research-v1`.

## Actual results

| Metric | Measured result |
|---|---:|
| Workflows executed | 6 |
| Research tasks executed | 10 |
| Retrieval calls | 13 |
| Distinct citation records within workflows | 6 |
| Exact citation resolutions | 6/6 |
| Exact source quote matches | 6/6 |
| Matching original source hashes | 6/6 |
| Original bytes matching fixture | 6/6 |
| Labeled relevant citation references | 9/9 |
| Tasks with an expected relevant source returned | 7/8 |
| Correct abstentions for deliberately absent evidence | 2/2 |

The six citation records are shared across nine task-level references where evidence supports multiple tasks within a workflow. Citation precision on the fixture is 100% (9/9 references); task-level evidence coverage on answerable tasks is 87.5% (7/8). Source accuracy measures the emitted citations' exactness and differs from task-level evidence coverage.

| Case | Result | Expected source found | Research HTTP time (ms) |
|---|---|---:|---:|
| r01 — backup and recovery | Evidence found | 2/2 | 280.89 |
| r02 — expenses and parental leave | Evidence found | 2/2 | 262.32 |
| r03 — retention and absent topic | Partial evidence | 1/1 answerable; abstained on absent task | 256.67 |
| r04 — absent topic | Insufficient evidence | Correct abstention | 162.83 |
| r05 — API throttling | Evidence found | 2/2 | 235.86 |
| r06 — paraphrased account recovery | Insufficient evidence | 0/1 | 166.01 |

The paraphrased account recovery question in r06 has relevant sources in the corpus, but the conservative term-overlap gate returned no evidence even after lexical refinement. This is a demonstrated coverage limitation of the current extractive planner and verifier. Improving semantic support requires broader evaluation and a stronger semantic approach.

## Automated regression

The final run of `python -m unittest discover -s tests -v` passed 29/29 tests in 5.568 seconds, including nine Phase 4 tests and all twenty earlier tests. The tests include source corruption and fabricated retrieval candidate simulations, an actual two-source workflow, forced deletion after retrieval, a cross-tenant candidate forced into the retriever output, stale URL resolution, recovery after a deliberately missed first retrieval, and cooperative workflow limit tests.

## Limitations

The experiment is a small synthetic workflow verification exercise, reusing the Phase 3 corpus. It does not measure independent generalization, semantic entailment, model-generated claim accuracy, adversarial prompt-injection outcomes or concurrent production throughput. The measured HTTP times are individual local sequential workflow timings. Browser interactions were not manually exercised.

The read-only coordinator produces structured extractive findings and verified source references. This establishes source provenance for its returned excerpts on the tested paths. It does not establish that every relevant source can be discovered, or that arbitrary questions are answered correctly or completely. Broader security and evaluation work remains Phase 5.
