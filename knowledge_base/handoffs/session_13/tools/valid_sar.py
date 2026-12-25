"""Can a filing that ARGUS has the data for pass FinCEN's official schema? Smallest honest attempt, scratch only."""
import sys
from lxml import etree
NS="www.fincen.gov/base"; q=lambda t:f"{{{NS}}}{t}"; n=[0]
def el(p,t,v=None,seq=False,**kids):
    e=etree.SubElement(p,q(t)); 
    if seq: n[0]+=1; e.set("SeqNum",str(n[0]))
    if v is not None: e.text=v
    return e
r=etree.Element(q("EFilingBatchXML"),nsmap={"fc2":NS}); 
for k,v in dict(TotalAmount="58800",PartyCount="6",ActivityCount="1",ActivityAttachmentCount="0",AttachmentCount="0").items(): r.set(k,v)
el(r,"FormTypeCode","SARX"); a=el(r,"Activity",seq=True); el(a,"FilingDateText","20261225")
s=el(a,"ActivityAssociation",seq=True); el(s,"InitialReportIndicator","Y")
def party(code,name,addr=True,phone=None,ids=(),reg=None,org=None,entity=False,acct=None,unknown=()):
    p=el(a,"Party",seq=True); el(p,"ActivityPartyTypeCode",code)
    if entity: el(p,"PartyAsEntityOrganizationIndicator","Y")
    if reg: el(p,"PrimaryRegulatorTypeCode",reg)
    x=el(p,"PartyName",seq=True); el(x,"PartyNameTypeCode","L"); el(x,"RawPartyFullName",name)
    if addr:
        d=el(p,"Address",seq=True)
        for k,v in (("RawCityText","Anytown"),("RawCountryCodeText","US"),("RawStateCodeText","CA"),("RawStreetAddress1Text","100 West Happy Valley Street"),("RawZIPCode","12345")): el(d,k,v)
    if phone: f=el(p,"PhoneNumber",seq=True); el(f,"PhoneNumberText",phone)
    for num,typ in ids:
        i=el(p,"PartyIdentification",seq=True)
        if num is None: el(i,"TINUnknownIndicator","Y")
        else: el(i,"PartyIdentificationNumberText",num); el(i,"PartyIdentificationTypeCode",typ)
    if org: o=el(p,"OrganizationClassificationTypeSubtype",seq=True); el(o,"OrganizationTypeID",org)
    if acct:
        pa=el(p,"PartyAccountAssociation",seq=True); el(pa,"PartyAccountAssociationTypeCode","7"); q1=el(pa,"Party",seq=True); el(q1,"ActivityPartyTypeCode","41"); i=el(q1,"PartyIdentification",seq=True); el(i,"PartyIdentificationNumberText","660623559"); el(i,"PartyIdentificationTypeCode","4"); ac=el(q1,"Account",seq=True); el(ac,"AccountNumberText",acct); z=el(ac,"PartyAccountAssociation",seq=True); el(z,"PartyAccountAssociationTypeCode","5")
party("35","Happy Valley Bank",phone="5305550100",ids=(("660623559","4"),("TBSATEST","28")))
party("37","Reviewer Name",addr=False)
party("30","Happy Valley Bank",ids=(("660623559","2"),),reg="3",org="2")
party("8","BSA Department",addr=False,phone="5305550101")
party("34","Happy Valley Bank",ids=(("660623559","4"),),reg="3",org="2")
party("33","Doe's Auto Sales",ids=((None,None),),entity=True,acct="1234567")
sa=el(a,"SuspiciousActivity",seq=True); el(sa,"SuspiciousActivityFromDateText","20030603"); el(sa,"SuspiciousActivityToDateText","20030613"); el(sa,"TotalSuspiciousAmountText","58800"); c=el(sa,"SuspiciousActivityClassification",seq=True); el(c,"SuspiciousActivitySubtypeID","106"); el(c,"SuspiciousActivityTypeID","1")
nn=el(a,"ActivityNarrativeInformation",seq=True); el(nn,"ActivityNarrativeSequenceNumber","1"); el(nn,"ActivityNarrativeText","Six cash deposits of $9,800 each were made between June 3 and June 12, 2003.")
etree.ElementTree(r).write(sys.argv[1],xml_declaration=True,encoding="UTF-8",pretty_print=True)
