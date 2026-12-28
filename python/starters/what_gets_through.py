def predict(scenario) -> list[str]:
    info = scenario.info()
    print("register of each part:", info["pcr_of"])
    answers = []

    for number, case in enumerate(info["cases"], 1):
        print(number, "|", case["machine"], "machine | changed:", case["changed"], "| loaded after boot:", case["loaded_after_boot"])
        print("   quote:", case["quote"], "| registers in it:", case["quoted_pcrs"], "| log:", case["log"])
        print("   sealed state:", case["sealed_state"], "| approved state:", case["approved_state"])

        # TODO: answer two questions for this machine.
        # Does the verifier accept the quote? Does the TPM release the secret?
        answers.append("neither")

    # One answer for each machine, in this order: "both", "quote only", "secret only" or "neither".
    # For now this says that nothing gets through.
    return answers
