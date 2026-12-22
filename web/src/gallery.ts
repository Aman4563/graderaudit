import { EXPLOITS, type Exploit } from "./submission";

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

/** Lists the exploits. Each button runs `onRun`. */
export function fillGallery(list: HTMLElement, onRun: (exploit: Exploit) => void): HTMLButtonElement[] {
  return EXPLOITS.map((exploit) => {
    const button = element("button", "", { type: "button", "data-exploit": exploit.id });
    button.append(element("strong", exploit.name), " ", element("span", exploit.plain));
    button.addEventListener("click", () => onRun(exploit));
    const item = element("li");
    item.append(button);
    list.append(item);
    return button;
  });
}

/** How an exploit works, its fix and its source, closed until someone asks. */
export function explain(exploit: Exploit): HTMLDetailsElement {
  const details = element("details");
  const fix = element("p");
  fix.append(element("strong", "Fix:"), ` ${exploit.fix.replaceAll("`", "")}`);
  const source = element("p", "Source: ");
  source.append(sourceLink(exploit.sources[0]!));
  details.append(
    element("summary", "How it works, and the fix"),
    element("p", exploit.summary.replaceAll("`", "")),
    fix,
    source,
  );
  return details;
}
