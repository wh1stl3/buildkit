from dataclasses import dataclass


@dataclass(frozen=True)
class Node:
    name: str
    dependencies: tuple
    capability: str


NODES = (
    Node("prepare", (), "prepare"),
    Node("definition", (), "definition"),
    Node("payload", ("prepare", "definition"), "payload"),
    Node("firmware", (), "firmware"),
    Node("bootimg", ("payload", "firmware"), "bootimg"),
)
