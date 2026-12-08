"""
In-memory background jobs for the web UI (one thread each).

Used by the interactive Benchmark tab and by every paper experiment. A job is a
plain dict the worker fills in while it runs:

    {"state": "running" | "done" | "error", "done": i, "total": n, "last": {...},
     "cancel": bool, "result": ..., "error": "..."}

`start(work)` runs `work(job)` on a thread; the worker updates job["done"/"total"/
"last"], polls job["cancel"], and returns the result. An exception in the worker
ends the job in state "error" with the message (a job can never be stuck "running").
The state is process-local: a server restart forgets running jobs — durable,
queued runs are the Schedule page's job (core/runqueue.py).
"""
import threading
import uuid

_JOBS = {}


def start(work, **meta):
    """meta is merged into the job dict as-is (e.g. exp_id=... so a later request can
    confirm that a job belongs to the experiment it is about to apply)."""
    job_id = uuid.uuid4().hex[:12]
    job = {"state": "running", "done": 0, "total": 0, "last": None, "cancel": False, **meta}
    _JOBS[job_id] = job

    def runner():
        try:
            job["result"] = work(job)
            job["state"] = "done"
        except Exception as e:                      # surfaced to the UI, never swallowed
            job["error"] = f"{type(e).__name__}: {e}"
            job["state"] = "error"

    threading.Thread(target=runner, daemon=True).start()
    return job_id


def get(job_id):
    return _JOBS.get(job_id)


def public(job):
    """The JSON the UI polls: progress always, result once done, message on error."""
    out = {"state": job["state"], "done": job.get("done", 0),
           "total": job.get("total", 0), "last": job.get("last")}
    if job["state"] == "done":
        out["result"] = job.get("result")
        for k in ("saved", "publish_error"):
            if k in job:
                out[k] = job[k]
    if job["state"] == "error":
        out["error"] = job.get("error", "error")
    return out


def cancel(job_id):
    job = _JOBS.get(job_id)
    if job:
        job["cancel"] = True
    return bool(job)


def progress_hooks(job):
    """(on_unit, should_cancel) callbacks that feed `job` — what experiments take."""
    def on_unit(i, total, *detail):
        job["done"], job["total"] = i, total
        job["last"] = {"detail": [str(d) for d in detail]}

    return on_unit, (lambda: bool(job.get("cancel")))
