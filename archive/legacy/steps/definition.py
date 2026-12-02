from ..adapter import invoke, registered


def run(ctx):
    return invoke(ctx, registered(ctx, "definition"))
