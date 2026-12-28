import re
def auth_results(a):
    return {k:(m.group(1).lower() if (m:=re.search(k+r'=(\w+)',a,re.I)) else 'not present') for k in('spf','dkim','dmarc')}
