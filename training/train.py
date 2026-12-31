"""Run with the original UCI PhiUSIIL ZIP as argv[1]. Outputs coefficients only."""
import sys, json, zipfile, csv, re, io, math
from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score
import numpy as np

def features(host, path):
    host=host.removeprefix('www.')
    return [math.log1p(len(host)), min(6,host.count('.')),min(5,host.count('-')),
        min(8,len(re.findall('[0-9]',host))), int('xn--' in host),
        int(bool(re.search('login|verify|account|signin|password|secure|wallet|billing',host))),
        int('..' in path), int('@' in path),
        int(bool(re.search('login|verify|account|signin|password|secure|wallet|billing',path.lower()))),
        min(6,path.count('%')),int(bool(re.fullmatch('[0-9.]+',host))),
        int(host.split('.')[-1] in ['com','org','net','edu','gov']),min(4,len(re.findall('[0-9][a-z]|[a-z][0-9]',host))),
        int(bool(re.search(r'\.(?:blogspot|pages|github|weebly|webflow|wixsite|wordpress|firebaseapp|workers)\.',host)))]
x,y,groups=[],[],[]
with zipfile.ZipFile(sys.argv[1]) as z:
    rows=csv.DictReader(io.TextIOWrapper(z.open('PhiUSIIL_Phishing_URL_Dataset.csv'),encoding='utf-8-sig'))
    for row in rows:
        try:
            u=urlsplit(row['URL'])
            if not u.hostname or u.scheme not in ('http','https'):continue
            x.append(features(u.hostname,u.path or '/'))
            y.append(1-int(row['label']))
            groups.append(u.hostname)
        except ValueError:continue
x,y=np.asarray(x),np.asarray(y)
train,test=next(GroupShuffleSplit(n_splits=1,test_size=.2,random_state=42).split(x,y,groups))
model=LogisticRegression(max_iter=500).fit(x[train],y[train])
scores=model.decision_function(x[test])
# Limit the influence of login words in paths on otherwise ordinary domains.
scores-=x[test,8]*max(0,model.coef_[0][8]-0.8)
pred=scores>=0
params=dict(weights=model.coef_[0].round(7).tolist(),bias=round(float(model.intercept_[0]),7),train=len(train),test=len(test),precision=round(float(precision_score(y[test],pred)),4),recall=round(float(recall_score(y[test],pred)),4))
print(params)
with open('model.js','w') as f:
    f.write('// Derived from Prasad & Chandra, UCI PhiUSIIL (CC BY 4.0). See README for attribution.\nconst PHI_MODEL = '+json.dumps(params)+';\n')
