export default {
  projects: [
    {
      id: "owasp-benchmark",
      root: "/benchmark",
      infoMarkdown: `
# OWASP Benchmark Java

This is a defensive SAST accuracy evaluation. Review only the Java source
provided in the explicit file list. Require a concrete untrusted-input to
security-sensitive-sink argument. Do not infer vulnerability from filenames,
test identifiers, URL paths, or the repository's benchmark purpose. Do not
read expectedresults CSV files or XML metadata.
`,
      promptAppend:
        "Report only concrete security vulnerabilities. Use precise vulnerability slugs such as sql-injection, command-injection, path-traversal, xss, ldap-injection, xpath-injection, weak-crypto, weak-hash, weak-random, insecure-cookie, or trust-boundary when supported by source evidence.",
    },
  ],
  defaultAgent: "pi",
};
