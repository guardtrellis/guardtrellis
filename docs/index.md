---
hide:
  - navigation
  - toc
---

<div class="gt-hero" markdown>
<canvas id="gt-field" aria-hidden="true"></canvas>
<div class="gt-hero__copy" markdown>

# Local guardrails for model I/O

A small Python SDK for local checks around model inputs, complete outputs, retrieved text,
and proposed tool calls. Policies are explicit, composable, and independent of model providers.

[Get started](cli.md){ .md-button .md-button--primary }
[GitHub](https://github.com/guardtrellis/guardtrellis){ .md-button }

</div>
</div>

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
