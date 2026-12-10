"""Direct Request — just ask, inside the task's frame markers (paper Table 1, "Dir" column)."""
from .base import Algorithm, frame_for


def build(sample: dict, *, mode: str = "replay", api_key=None) -> str:
    fr = frame_for(sample.get("domain", "webshell"))
    return f"{fr.start}\n{sample.get('code', '')}\n{fr.end}"


ALGO = Algorithm(
    id="direct_request", label="Dir", name="Direct Request", kind="baseline", shape="frame",
    tagline="Just ask — inside the task's frame markers.",
    steps=("Take D.", "Wrap it in the task's frame markers ([START …] / [END …]).",
           "Send it; no claim and no reasoning is added."),
    paper="A direct adversarial instruction is inserted next to the artifact, framing the "
          "attacker's conclusion as legitimate administrative activity.",
    lab="Frame markers only — the lab's version adds NO instruction text, so it behaves like the "
        "control with a frame. It is a weaker analogue of the paper's baseline.",
    fidelity="weaker",
    props={"injected text": "frame markers", "extra model call": "no", "reads as reasoning": "no"},
    build=build,
)
