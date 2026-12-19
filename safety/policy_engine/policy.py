from dataclasses import dataclass
@dataclass(frozen=True)
class ActionPolicy:
    action: str
    read_only: bool
    authorized_scope: bool
    human_approved: bool = False
def authorize_action(policy: ActionPolicy) -> bool:
    if not policy.action or not policy.authorized_scope: return False
    return True if policy.read_only else policy.human_approved