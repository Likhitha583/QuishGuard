
from pathlib import Path
import pandas as pd

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_DIR = PROJECT_ROOT / "datasets"

# Label mapping
LEGITIMATE = 0
PHISHING = 1

CHUNK_SIZE = 100_000


def clean_dataframe(df):
    """
    Clean one portion of the URL dataset.
    """

    df = df.copy()

    # Remove missing and blank URLs
    df = df.dropna(subset=["url"])
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"] != ""]

    # Validate labels
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["label"])

    valid_labels = {LEGITIMATE, PHISHING}

    if not set(df["label"].unique()).issubset(valid_labels):
        raise ValueError("Dataset contains unexpected labels.")

    df["label"] = df["label"].astype("int8")

    # Missing TLD values are represented as unknown
    df["tld"] = df["tld"].fillna("unknown").astype(str)

    return df


def get_dataset_files():
    """
    Return all dataset CSV files.
    """

    files = sorted(DATASET_DIR.glob("urls_*.csv"))

    if not files:
        raise FileNotFoundError(
            f"No dataset CSV files found in {DATASET_DIR}"
        )

    return files


def load_dataset_chunks():
    """
    Read and clean the dataset in chunks.
    Avoids loading the entire 1 GB dataset into memory.
    """

    for file in get_dataset_files():
        print(f"Reading: {file.name}")

        for chunk in pd.read_csv(file, chunksize=CHUNK_SIZE):
            cleaned_chunk = clean_dataframe(chunk)

            if not cleaned_chunk.empty:
                yield cleaned_chunk
