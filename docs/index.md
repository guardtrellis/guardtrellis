---
hide:
  - navigation
  - toc
---

<div class="gt-hero" markdown>
<div class="gt-hero__copy" markdown>

# Local guardrails for model I/O

A small Python SDK for local checks around model inputs, complete outputs, retrieved text,
and proposed tool calls. Policies are explicit, composable, and independent of model providers.

[Get started](quickstart.md){ .md-button .md-button--primary }
[GitHub](https://github.com/guardtrellis/guardtrellis){ .md-button }

</div>
<div class="gt-stage" aria-hidden="true">
<div class="gt-stage__mark"></div>
<div class="gt-counter">demo · checked <b data-k="checked">0</b> · redacted <b data-k="redacted">0</b> · blocked <b data-k="blocked">0</b></div>
</div>
</div>

```sh
python -m pip install guardtrellis
```

Supported Python: 3.11–3.14. See [PyPI](https://pypi.org/project/guardtrellis/) for the
current release and the [quickstart](quickstart.md) for a first guard.

## Start here

- [Quickstart](quickstart.md): install and write a first guard.
- [Check one local fixture](cli.md) with the policy CLI.
- [API contracts](api.md) for the public Python surface.
- [Limitations and trust boundaries](limitations.md) before relying on any check.
- Provider callbacks: [OpenAI](openai.md), [Azure OpenAI](azure_openai.md), [Gemini](gemini.md).
