# GuardTrellis

![GuardTrellis logo: a woven shield with a green check mark](assets/guardtrellis-logo.png){ width="300" }

A small Python SDK for local checks around model inputs, complete outputs, retrieved text,
and proposed tool calls. Policies are explicit, composable, and independent of model providers.

```sh
python -m pip install guardtrellis
```

Supported Python: 3.11–3.14. See [PyPI](https://pypi.org/project/guardtrellis/) for the
current release and the [README](https://github.com/guardtrellis/guardtrellis#quickstart)
for the quickstart.

## Start here

- [Check one local fixture](cli.md) with the policy CLI.
- [API contracts](api.md) for the public Python surface.
- [Limitations and trust boundaries](limitations.md) before relying on any check.
- Provider callbacks: [OpenAI](openai.md), [Azure OpenAI](azure_openai.md), [Gemini](gemini.md).
