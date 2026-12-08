
# AI-Based Phishing Email Detection System

## 1. Project Overview
This project uses Machine Learning and Natural Language Processing
to classify email messages as Safe or Phishing.

## 2. Objective
To identify suspicious email messages and help users avoid
phishing attacks, fake offers and credential theft attempts.

## 3. Technologies Used
- Python
- Pandas
- Scikit-learn
- TF-IDF Vectorization
- Logistic Regression
- Multinomial Naive Bayes
- Random Forest
- Matplotlib
- Pickle

## 4. Dataset
The project uses a phishing email dataset containing
Safe Email and Phishing Email categories.

## 5. Methodology
1. Dataset collection
2. Data cleaning and preprocessing
3. Text feature extraction using TF-IDF
4. Model training
5. Model comparison
6. Model evaluation
7. Final email prediction

## 6. Machine Learning Models
- Logistic Regression
- Multinomial Naive Bayes
- Random Forest Classifier

The best model was selected using the F1 score
from the model comparison program.

## 7. Evaluation
The model was evaluated using:
- Accuracy
- Precision
- Recall
- F1 Score
- Confusion Matrix

The preliminary evaluation achieved approximately
97.66% accuracy on the test split.

## 8. System Features
- Email classification
- Suspicious phrase detection
- URL detection
- Risk-level indication
- Safety recommendations

## 9. How to Run
Install dependencies:

pip install -r requirements.txt

Run the final prediction program:

python predict_final.py

## 10. Limitations
- The model may incorrectly classify some emails.
- New phishing techniques may not be detected.
- URL presence alone does not prove an email is malicious.
- The risk level is a simple heuristic, not a validated
  security risk score.

## 11. Conclusion
The project demonstrates how Machine Learning and NLP
can be used to detect potentially fraudulent email messages.

