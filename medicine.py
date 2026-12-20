"""Medicine lookups from openFDA (official U.S. drug labels and recalls), checked against a health profile."""
import os
import re
import time

import requests

OPENFDA = "https://api.fda.gov/drug"
CACHE_SECONDS = 24 * 3600
_cache = {}

# openFDA uses U.S. names; common international names are mapped so they still match.
SYNONYMS = {
    "paracetamol": "acetaminophen",
    "salbutamol": "albuterol",
    "adrenaline": "epinephrine",
    "frusemide": "furosemide",
    "glibenclamide": "glyburide",
    "lignocaine": "lidocaine",
    "pethidine": "meperidine",
    "co-amoxiclav": "amoxicillin and clavulanate potassium",
    "levothyroxine sodium": "levothyroxine",
    "thyroxine": "levothyroxine",
    "rifampicin": "rifampin",
    "cyclosporin": "cyclosporine",
}

# (section key, title) in the order patients usually need them. Several keys can share a title
# because OTC and prescription labels name the same section differently.
SECTIONS = [
    ("boxed_warning", "Boxed warning (most serious)"),
    ("purpose", "Purpose"),
    ("indications_and_usage", "What it is used for"),
    ("do_not_use", "Do not use"),
    ("contraindications", "Do not use"),
    ("ask_doctor", "Ask a doctor before use if you have"),
    ("ask_doctor_or_pharmacist", "Ask a doctor or pharmacist if you are taking"),
    ("warnings", "Warnings"),
    ("warnings_and_cautions", "Warnings"),
    ("drug_interactions", "Interactions with other medicines"),
    ("when_using", "When using this product"),
    ("stop_use", "Stop use and ask a doctor if"),
    ("pregnancy_or_breast_feeding", "Pregnancy and breastfeeding"),
    ("pregnancy", "Pregnancy"),
    ("adverse_reactions", "Side effects"),
    ("dosage_and_administration", "How to take it"),
]
SECTION_LIMIT = 1500

CONDITION_TERMS = {
    "Diabetes": ["diabetes", "diabetic", "blood sugar"],
    "High blood pressure": ["high blood pressure", "hypertension"],
    "Heart disease": ["heart disease", "heart failure", "heart attack", "cardiovascular"],
    "Asthma or COPD": ["asthma", "copd", "bronchospasm"],
    "Kidney disease": ["kidney", "renal"],
    "Liver disease": ["liver", "hepatic"],
    "Thyroid disorder": ["thyroid"],
    "Blood clotting disorder": ["bleeding", "anticoagulant", "blood thinner", "clotting"],
    "Mental health condition": ["depression", "suicid", "antidepressant", "maoi"],
    "Weakened immune system": ["immunosuppress", "immune system"],
}
# Labels usually warn about a drug class ("blood thinners"), not individual drug names, so common
# medicines are mapped to their class and the words labels use for it.
MEDICINE_CLASSES = [
    ("a blood thinner", ["warfarin", "apixaban", "rivaroxaban", "dabigatran", "edoxaban", "clopidogrel", "heparin",
                         "enoxaparin", "ticagrelor", "prasugrel"],
     ["anticoagula", "thinning the blood", "blood thinner", "antiplatelet"]),
    ("an antidepressant", ["sertraline", "fluoxetine", "escitalopram", "citalopram", "paroxetine", "venlafaxine",
                           "duloxetine", "amitriptyline"], ["ssri", "serotonin", "antidepressant"]),
    ("an MAO inhibitor", ["phenelzine", "selegiline", "tranylcypromine", "isocarboxazid"], ["maoi", "monoamine oxidase"]),
    ("a diabetes medicine", ["metformin", "insulin", "glipizide", "gliclazide", "glimepiride", "sitagliptin"],
     ["diabetes", "insulin", "hypoglycemi", "blood sugar"]),
    ("a blood pressure medicine", ["lisinopril", "enalapril", "ramipril", "losartan", "valsartan", "telmisartan",
                                   "amlodipine", "hydrochlorothiazide", "furosemide", "metoprolol", "atenolol"],
     ["ace inhibitor", "angiotensin", "diuretic", "beta blocker", "beta-blocker", "antihypertensive"]),
    ("a steroid", ["prednisone", "prednisolone", "dexamethasone", "methylprednisolone"], ["corticosteroid", "steroid"]),
    ("a sedative", ["alprazolam", "diazepam", "lorazepam", "clonazepam", "zolpidem"], ["sedative", "tranquilizer", "sleep aid", "benzodiazepine"]),
]
NOT_AN_ANSWER = {"none", "no", "nil", "na", "n/a", "nothing", "not any"}


class MedicineServiceError(Exception):
    pass


def _get(endpoint, params):
    if os.environ.get("OPENFDA_API_KEY"):
        params = {**params, "api_key": os.environ["OPENFDA_API_KEY"]}
    try:
        response = requests.get(f"{OPENFDA}/{endpoint}.json", params=params, timeout=(8, 20))
    except requests.RequestException as err:
        raise MedicineServiceError("The FDA medicine database could not be reached.") from err
    if response.status_code == 404:
        return []
    if not response.ok:
        raise MedicineServiceError("The FDA medicine database is busy. Please try again shortly.")
    return response.json().get("results", [])


def _clean(text):
    text = re.sub(r"\s+", " ", str(text)).strip()
    # Labels often repeat the section heading as the first words, e.g. "WARNINGS Allergy alert: ...".
    text = re.sub(r"^(\d+(\.\d+)*\s+)?[A-Z][A-Z &/,-]{3,40}(?=\s[A-Z][a-z]|\s[•*-])\s*", "", text)
    return text if len(text) <= SECTION_LIMIT else text[:SECTION_LIMIT].rsplit(" ", 1)[0] + "…"


def _score(label, term):
    names = label.get("openfda", {})
    generics = [g.upper() for g in names.get("generic_name", [])]
    brands = [b.upper() for b in names.get("brand_name", [])]
    t = term.upper()
    score = 0
    if t in generics or t in brands:
        score += 4
    if any(g.startswith(t) and " AND " not in g for g in generics):
        score += 3
    if any(" AND " in g for g in generics):
        score -= 2  # prefer single-ingredient products over combinations
    return score + sum(1 for key, _ in SECTIONS if key in label) * 0.1


def _recalls(term):
    rows = _get("enforcement", {"search": f'product_description:"{term}"', "sort": "report_date:desc", "limit": 5})
    recalls = []
    for row in rows:
        date = row.get("report_date", "")
        recalls.append({
            "date": f"{date[:4]}-{date[4:6]}-{date[6:]}" if len(date) == 8 else date,
            "classification": row.get("classification", ""),
            "status": row.get("status", ""),
            "reason": _clean(row.get("reason_for_recall", ""))[:300],
            "product": _clean(row.get("product_description", ""))[:200],
        })
    return recalls


def lookup(name):
    """Returns label details and recent recalls for a medicine name, or None if openFDA has no label."""
    term = re.sub(r"[^A-Za-z0-9 \-]", "", name).strip()
    term = SYNONYMS.get(term.lower(), term)
    cached = _cache.get(term.lower())
    if cached and time.time() - cached[0] < CACHE_SECONDS:
        return cached[1]

    labels = _get("label", {"search": f'openfda.generic_name:"{term}" openfda.brand_name:"{term}" '
                                      f'openfda.substance_name:"{term}"', "limit": 10})
    if not labels:
        _cache[term.lower()] = (time.time(), None)
        return None

    label = max(labels, key=lambda item: _score(item, term))
    names = label.get("openfda", {})
    sections, seen_titles = [], set()
    for key, title in SECTIONS:
        if key in label and title not in seen_titles:
            seen_titles.add(title)
            sections.append({"key": key, "title": title, "text": _clean(" ".join(label[key]))})

    result = {
        "query": name,
        "searched_as": term,
        "brand_names": names.get("brand_name", [])[:3],
        "generic_names": names.get("generic_name", [])[:3],
        "manufacturer": (names.get("manufacturer_name") or [""])[0],
        "product_type": (names.get("product_type") or [""])[0],
        "route": names.get("route", [])[:2],
        "sections": sections,
        "full_text": " ".join(" ".join(label.get(key, [])) for key, _ in SECTIONS).lower(),
        "recalls": _recalls(term),
        "set_id": label.get("set_id", ""),
    }
    _cache[term.lower()] = (time.time(), result)
    return result


def _split_list(text):
    parts = re.split(r"[,;/\n]|\band\b", str(text or ""), flags=re.I)
    return [p.strip().lower() for p in parts if len(p.strip()) >= 3 and p.strip().lower() not in NOT_AN_ANSWER]


def personal_alerts(info, profile, who):
    """Rule-based checks of the label against the profile. Deliberately simple and transparent, never AI."""
    if not profile:
        return []
    text = info["full_text"]
    names = " ".join(info["generic_names"] + info["brand_names"]).lower()
    alerts = []

    for allergy in _split_list(profile.get("allergies")):
        if allergy in names or allergy in text:
            alerts.append({"level": "danger", "text": f"{who} listed an allergy to \"{allergy}\", and this medicine's "
                                                      f"label mentions it. Do not take it without asking a doctor."})

    for med in _split_list(profile.get("medications")):
        word = med.split()[0]
        if len(word) < 4:
            continue
        if word in names:
            alerts.append({"level": "warning", "text": f"\"{med}\" is already on the medicine list and contains the same "
                                                       f"ingredient. Taking both could mean a double dose."})
        elif word in text:
            alerts.append({"level": "warning", "text": f"The label mentions \"{word}\", which is on the medicine list. "
                                                       f"Ask a pharmacist whether these are safe together."})
        else:
            for class_name, drugs, label_terms in MEDICINE_CLASSES:
                hit = next((t for t in label_terms if t in text), None)
                if word in drugs and hit:
                    alerts.append({"level": "warning", "text": f"\"{med}\" ({class_name}) is on the medicine list, and this "
                                                               f"label warns about combining it with {class_name.split(' ', 1)[1]}s "
                                                               f"(mentions \"{hit}\"). Ask a pharmacist before taking both."})
                    break

    for condition in profile.get("conditions") or []:
        terms = CONDITION_TERMS.get(condition, [])
        hit = next((t for t in terms if t in text), None)
        if hit:
            alerts.append({"level": "warning", "text": f"The label has warnings related to {condition.lower()} "
                                                       f"(mentions \"{hit}\"). Check with a doctor before use."})

    pregnancy = profile.get("pregnancy")
    if pregnancy in ("Pregnant", "Possibly pregnant", "Breastfeeding"):
        alerts.append({"level": "warning", "text": f"Marked as {pregnancy.lower()}: read the pregnancy section below "
                                                   f"and ask a doctor before using any medicine."})

    try:
        age = int(float(profile.get("age")))
    except (TypeError, ValueError):
        age = None
    if age is not None and age < 12 and re.search(r"children under (12|6|2|4)", text):
        alerts.append({"level": "warning", "text": f"The label has age limits for children, and the age on file is {age}. "
                                                   f"Check the dosing section or ask a pharmacist."})
    if age is not None and age >= 65 and re.search(r"geriatric|elderly|65 years", text):
        alerts.append({"level": "info", "text": "The label has notes for older adults (65+). Lower doses are sometimes advised."})

    return alerts
