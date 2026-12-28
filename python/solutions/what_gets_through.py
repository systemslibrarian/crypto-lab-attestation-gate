def predict(scenario) -> list[str]:
    info = scenario.info()
    answers = []
    for case in info["cases"]:
        changed = case["changed"]
        asked = case["machine"] == "asked"

        # The verifier: a trusted machine, today's nonce, and the reference value in every quoted register.
        # The signed digest gives a change away, whatever log is sent with it.
        seen = any(info["pcr_of"][part] in case["quoted_pcrs"] for part in changed)
        quote = asked and case["quote"] == "fresh" and not seen

        # The TPM: its own blob, and all four registers as they were when the secret was sealed,
        # or as they are in a state that the vendor has signed. It uses no nonce and no reference value.
        secret = asked and (case["sealed_state"] == changed or case["approved_state"] == changed)

        if quote and secret:
            answers.append("both")
        elif quote:
            answers.append("quote only")
        elif secret:
            answers.append("secret only")
        else:
            answers.append("neither")
    return answers
