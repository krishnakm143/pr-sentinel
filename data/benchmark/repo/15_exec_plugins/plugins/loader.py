import ast


def load_plugin(source: str, namespace: dict) -> dict:
    exec(source, namespace)
    return namespace


def load_defaults(raw: str) -> dict:
    return ast.literal_eval(raw)


def prepare(model):
    model.eval()
    return model
