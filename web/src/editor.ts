import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { python } from "@codemirror/lang-python";
import { bracketMatching, HighlightStyle, indentUnit, syntaxHighlighting } from "@codemirror/language";
import { EditorState } from "@codemirror/state";
import { EditorView, keymap, lineNumbers } from "@codemirror/view";
import { tags } from "@lezer/highlight";

export interface Editor {
  text(): string;
  show(text: string, isPython: boolean): void;
}

// The colours are custom properties, so they follow the page's light or dark theme.
const colours = HighlightStyle.define([
  { tag: tags.keyword, color: "var(--code-keyword)" },
  { tag: [tags.string, tags.special(tags.string)], color: "var(--code-string)" },
  { tag: [tags.number, tags.bool, tags.null], color: "var(--code-number)" },
  { tag: tags.comment, color: "var(--muted)", fontStyle: "italic" },
  { tag: [tags.function(tags.definition(tags.variableName)), tags.className], color: "var(--code-name)" },
]);

const theme = EditorView.theme({
  "&": { height: "100%", fontSize: "0.9375rem", color: "var(--ink)", backgroundColor: "var(--panel)" },
  "&.cm-focused": { outline: "none" },
  ".cm-scroller": { fontFamily: "var(--mono)", lineHeight: "1.5" },
  ".cm-content": { padding: "0.75rem 0", caretColor: "var(--ink)" },
  ".cm-line": { padding: "0 0.75rem" },
  ".cm-gutters": { color: "var(--muted)", backgroundColor: "transparent", border: "none" },
  ".cm-cursor": { borderLeftColor: "var(--ink)" },
  "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, ::selection": {
    backgroundColor: "var(--selection)",
  },
});

// When someone types over highlighted code, Chrome keeps its colours in a style attribute, which the
// content policy blocks. So the editor makes that change itself.
const typeOverSelection = EditorView.domEventHandlers({
  beforeinput: (event, view) => {
    const text = event.data;
    const typed = event.inputType === "insertText" && text !== null && !event.isComposing;
    if (!typed || !event.cancelable || view.state.selection.main.empty) return false;
    event.preventDefault();
    view.dispatch(view.state.replaceSelection(text), { userEvent: "input.type", scrollIntoView: true });
    return true;
  },
});

export function createEditor(host: HTMLElement, label: string, onChange: () => void): Editor {
  // In a shadow root the editor adds its styles through the DOM. In the page it would add a <style>
  // element, which the content policy blocks.
  const root = host.attachShadow({ mode: "open" });
  const state = (text: string, isPython: boolean) =>
    EditorState.create({
      doc: text,
      extensions: [
        // No Tab binding: Tab has to leave the editor for people who use only a keyboard.
        keymap.of([...defaultKeymap, ...historyKeymap]),
        history(),
        EditorState.tabSize.of(4),
        indentUnit.of("    "),
        ...(isPython ? [python(), lineNumbers(), bracketMatching()] : [EditorView.lineWrapping]),
        syntaxHighlighting(colours),
        theme,
        typeOverSelection,
        EditorView.contentAttributes.of({
          "aria-label": label,
          tabindex: "0",
          autocapitalize: "off",
          autocorrect: "off",
          spellcheck: "false",
        }),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) onChange();
        }),
      ],
    });
  const view = new EditorView({ state: state("", true), parent: root, root });
  return {
    text: () => view.state.doc.toString(),
    show: (text, isPython) => view.setState(state(text, isPython)),
  };
}
