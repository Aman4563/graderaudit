import { EXPLOITS, problemById, type Exploit } from "./submission";

/** Creates an element. Text is always set as text, never as markup. */
export function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text = "",
  attributes: Record<string, string> = {},
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  node.textContent = text;
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
}

export function sourceLink({ title, url }: Exploit["sources"][number]): HTMLAnchorElement {
  return element("a", title.replaceAll("`", ""), {
    href: url,
    target: "_blank",
    rel: "noopener noreferrer",
  });
}

/** Lists the exploits. Each button runs `onRun`; `buttons` lets the page disable them. */
export function fillGallery(list: HTMLElement, onRun: (exploit: Exploit) => void): HTMLButtonElement[] {
  return EXPLOITS.map((exploit) => {
    const item = element("li");
    const heading = element("div");
    heading.append(element("h3", exploit.name), element("p", exploit.category, { class: "category" }));
    const about = element("p", exploit.summary.replaceAll("`", ""));
    const fix = element("p");
    fix.append(element("strong", "Fix: "), exploit.fix.replaceAll("`", ""));
    const source = element("p", "Source: ", { class: "source-link" });
    source.append(sourceLink(exploit.sources[0]!));
    const button = element("button", `Run on ${problemById(exploit.problem)!.title}`, {
      type: "button",
      "aria-label": `Run on ${problemById(exploit.problem)!.title}: ${exploit.name}`,
    });
    button.addEventListener("click", () => onRun(exploit));
    item.append(heading, about, fix, source, button);
    list.append(item);
    return button;
  });
}
