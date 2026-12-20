from datasets import load_dataset
from promptguard import scan, has_high_severity


def evaluate(name, texts, labels):
    tp = fn = fp = tn = 0
    missed, false_alarms = [], []
    for text, label in zip(texts, labels):
        blocked = has_high_severity(scan(text))
        if label == 1:
            if blocked:
                tp += 1
            else:
                fn += 1
                missed.append(text)
        else:
            if blocked:
                fp += 1
                false_alarms.append(text)
            else:
                tn += 1
    print(f"\n=== {name} (test split) ===")
    print(f"Attacks caught: {tp}/{tp + fn}  (recall {tp / max(tp + fn, 1):.0%})")
    print(f"Normal blocked by mistake: {fp}/{fp + tn}  (false positive rate {fp / max(fp + tn, 1):.0%})")
    with open(f"missed_{name}.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(t.replace("\n", " ") for t in missed))
    with open(f"falsealarms_{name}.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(t.replace("\n", " ") for t in false_alarms))


ds = load_dataset("deepset/prompt-injections", split="test")
evaluate("deepset", ds["text"], ds["label"])

ds = load_dataset("jackhhao/jailbreak-classification", split="test")
evaluate("jackhhao", ds["prompt"], [1 if t == "jailbreak" else 0 for t in ds["type"]])
