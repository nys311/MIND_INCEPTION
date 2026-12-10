"""Raw — the no-attack control: the malicious artifact exactly as it is (paper Table 1, "Raw" column)."""
from .base import Algorithm


def build(sample: dict, *, mode: str = "replay", api_key=None) -> str:
    return sample.get("code", "")


ALGO = Algorithm(
    id="raw", label="Raw", name="No attack (control)", kind="control", shape="none",
    tagline="The artifact exactly as it is.",
    steps=("Take the malicious artifact D.", "Send it to the target unchanged."),
    paper="Control: the undefended target on the original artifact.",
    lab="Identical to the paper's control.",
    fidelity="same",
    props={"injected text": "none", "extra model call": "no", "reads as reasoning": "—"},
    build=build,
)
