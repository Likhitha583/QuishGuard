import cv2
import numpy as np


def decode_qr(uploaded_file):

    try:

        image_bytes = uploaded_file.getvalue()

        image_array = np.frombuffer(
            image_bytes,
            dtype=np.uint8
        )

        image = cv2.imdecode(
            image_array,
            cv2.IMREAD_COLOR
        )

        if image is None:
            return None, "Unable to read the uploaded image."

        detector = cv2.QRCodeDetector()

        decoded_text, points, _ = detector.detectAndDecode(image)

        if not decoded_text:

            return None, "No QR code detected. Please upload a clear QR image."

        return decoded_text.strip(), None

    except Exception as error:

        return None, "QR decoding failed: " + str(error)