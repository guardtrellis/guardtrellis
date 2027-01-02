# Support

If setup fails, run **GuardTrellis: Check Setup** and follow the message, and **GuardTrellis: Show Setup Report** for what `guardtrellis doctor` found. The platform-specific extension carries its own binary; a development build without one needs `guardtrellis.binaryPath` in User Settings, the absolute path to a `guardtrellis` executable outside your workspace whose `guardtrellis version --json` lists protocol 1.

Report extension bugs on the [GuardTrellis issue tracker](https://github.com/guardtrellis/guardtrellis/issues). [Report vulnerabilities privately](https://github.com/guardtrellis/guardtrellis/security/advisories/new). If the private form is unavailable, ask for a private contact in an issue without describing the vulnerability.

Include the extension version, VS Code version, OS, the binary version from **GuardTrellis: Check Setup**, and the GuardTrellis message. For a policy check, include the stage, policy, enabled options, and relevant finding codes. Reproduce the behavior with a fictional sample and schema where possible. Keep credentials, private text, private settings, real blocked literals, and real findings locations out of support reports.

For detector coverage questions, see the GuardTrellis SDK's detector catalogue and limitations (`sdk/docs/` in [the GuardTrellis repository](https://github.com/guardtrellis/guardtrellis)) for the version you have.
