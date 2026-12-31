import { defineConfig } from 'vitepress'

const repo = 'https://github.com/justcompile/ids'

// The documentation site: `make docs` builds it, `make docs-serve` serves it
// while editing. Pages are the Markdown files in docs/, which also read on
// GitHub; this file only adds the navigation.
export default defineConfig({
  title: 'ids',
  description: 'Network and host intrusion detection, in Rust',
  base: '/ids/',
  cleanUrls: true,
  lang: 'en',
  // A broken link between pages fails the build; these are examples.
  ignoreDeadLinks: 'localhostLinks',
  srcExclude: ['**/node_modules/**'],
  head: [['meta', { name: 'theme-color', content: '#0f766e' }]],
  themeConfig: {
    nav: [
      { text: 'Guide', link: '/quick-start', activeMatch: '^/(introduction|quick-start|running/|detection/)' },
      { text: 'Reference', link: '/reference/configuration', activeMatch: '^/(reference/|limitations)' },
      { text: 'Internals', link: '/architecture', activeMatch: '^/(architecture|development|design/|acknowledgements)' },
      { text: 'Releases', link: `${repo}/releases` },
    ],
    sidebar: [
      {
        text: 'Getting started',
        items: [
          { text: 'What ids is', link: '/introduction' },
          { text: 'Quick start', link: '/quick-start' },
        ],
      },
      {
        text: 'Running ids',
        items: [
          { text: 'Ways to run it', link: '/running/' },
          { text: 'Network sensor', link: '/running/sensor' },
          { text: 'Host agent', link: '/running/agent' },
          { text: 'Collector and dashboard', link: '/running/collector' },
          { text: 'systemd services', link: '/running/systemd' },
          { text: 'Kubernetes', link: '/running/kubernetes' },
        ],
      },
      {
        text: 'Detection',
        items: [
          { text: 'Rules', link: '/detection/rules' },
          { text: 'Suppressions', link: '/detection/suppressions' },
          { text: 'Anomaly baselines', link: '/detection/anomaly' },
          { text: 'Threat intel', link: '/detection/threat-intel' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Configuration', link: '/reference/configuration' },
          { text: 'Alert format', link: '/reference/alerts' },
          { text: 'HTTP API', link: '/reference/api' },
          { text: 'Limitations', link: '/limitations' },
        ],
      },
      {
        text: 'Internals',
        items: [
          { text: 'Architecture', link: '/architecture' },
          { text: 'Development', link: '/development' },
          { text: 'Design: telemetry and retrohunting', link: '/design/telemetry-and-retrohunting' },
          { text: 'Design: ids on Kubernetes', link: '/design/kubernetes' },
          { text: 'Acknowledgements', link: '/acknowledgements' },
        ],
      },
    ],
    outline: { level: [2, 3], label: 'On this page' },
    search: { provider: 'local' },
    socialLinks: [{ icon: 'github', link: repo }],
    editLink: { pattern: `${repo}/edit/main/docs/:path`, text: 'Suggest a change to this page' },
    footer: { message: 'Licensed under MIT or Apache-2.0.' },
  },
})
