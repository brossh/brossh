# I build tools for people who look after servers.

Independent developer · Rust · Windows & Linux

I make [Shibboleet](https://github.com/brossh/shibboleet), an open-source desktop app for managing servers and supervising AI agents. You can compare results across machines, move files between hosts and decide which changes an agent needs permission to make. I also make a comedy series about a tea shop with an unusually eventful IT department.

[**See the project**](https://brossh.github.io/shibboleet/) · [**Read the development story**](https://brossh.github.io/shibboleet/story.html) · [**Build it locally**](https://brossh.github.io/shibboleet/guide.html)

[![The cast of Raj’s Tea introduces Shibboleet](https://raw.githubusercontent.com/brossh/shibboleet/main/docs/art/intro.webp)](https://brossh.github.io/shibboleet/#episodes)

## Selected work

### Shibboleet · Desktop engineering

I brought terminal sessions, SFTP, tunnels and remote desktops together around a shared server profile. The application uses Rust and egui. My work spans the interface, transport integration, local credential storage, Windows packaging and Linux builds.

One detail I care about is what happens on the first launch after an update. When the project changed its name from BroSSH, existing users still needed to find their profiles. The new app recognizes the old data directories.

[Explore the desktop code](https://github.com/brossh/shibboleet/tree/main/crates/gui) · [SSH transport](https://github.com/brossh/shibboleet/tree/main/crates/ssh-transport)

### Human review for AI assistants · Developer tooling

I built an MCP integration that lets an operator watch an assistant work in a terminal and review sensitive actions. A proposed edit can be a single line in a long file. Showing that line makes the decision easier to understand.

[Explore the MCP integration](https://github.com/brossh/shibboleet/tree/main/crates/mcp) · [Try a decision in the browser](https://brossh.github.io/shibboleet/#result)

### Raj’s Tea · Technical storytelling

I write and produce short episodes about a family running a tea shop. The nephew once cleaned all the code off the homepage. His uncle needed file history. That became a lesson in restoring an earlier version of a remote file.

I use isolated demo machines, a dedicated capture window, scripted interactions and FFmpeg. I also put together an illustrated user manual and examples for automating desktop tasks with AutoIt.

[Watch scenes from the series](https://brossh.github.io/shibboleet/#episodes) · [Browse the automation examples](https://github.com/brossh/shibboleet/tree/main/automation/autoit)

## How I work

I start with a task someone can repeat, build the smallest useful example, then try it on a separate machine. Recording the result often catches things that a passing test can miss, like a warning that arrives too late or a button whose label makes sense only to its author.

For project questions and reproducible bug reports, [open an issue](https://github.com/brossh/shibboleet/issues). Please leave out private hostnames, tokens and credentials.
