package main

import (
	"context"
	"errors"
	"net/http"
	"time"
)

func webDNSProfiles(w http.ResponseWriter, _ *http.Request) {
	profiles, err := dnsProfiles()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	webJSON(w, http.StatusOK, profiles)
}

func webSaveDNSProfile(w http.ResponseWriter, r *http.Request) {
	var profile dnsProfile
	if !decodeConsoleJSON(w, r, &profile) {
		return
	}
	if profile.Name == "" {
		profile.Name = suggestedDNSProfileName(profile.Provider, dnsName(profile.Zone))
	}
	if err := profile.validate(); err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	if err := saveDNSProfile(profile); err != nil {
		webError(w, http.StatusConflict, err)
		return
	}
	webJSON(w, http.StatusOK, profile.dnsProfileInfo)
}

func webAssignedDomains(w http.ResponseWriter, _ *http.Request) {
	domains, err := listAssignedDomains()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	webJSON(w, http.StatusOK, domains)
}

type consoleDomain struct {
	Name       string `json:"name"`
	DNSProfile string `json:"dns_profile"`
	Target     string `json:"target"`
	Contact    string `json:"acme_email"`
}

func (r consoleRequest) domainArgs() ([]string, error) {
	if r.Domain == nil || !instanceName.MatchString(r.Host) || !instanceName.MatchString(r.Name) {
		return nil, errors.New("choose a VM and its domain")
	}
	d := r.Domain
	name, err := normalizeDomain(d.Name)
	if err != nil {
		return nil, err
	}
	if !instanceName.MatchString(d.DNSProfile) {
		return nil, errors.New("choose a saved DNS profile")
	}
	args := []string{"domain", "assign", r.Host + "/" + r.Name, name, "--dns-profile=" + d.DNSProfile}
	if r.VMID != "" {
		args = append(args, "--expect-id="+r.VMID)
	}
	if d.Target != "" {
		args = append(args, "--public-target="+d.Target)
	}
	if d.Contact != "" {
		if !mailbox(d.Contact) {
			return nil, errors.New("provide a valid ACME email address")
		}
		args = append(args, "--acme-email="+d.Contact)
	}
	return args, nil
}

func webDomainRecords(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	domain, err := normalizeDomain(query.Get("domain"))
	if err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	var validation dnsProfile
	if name := query.Get("validation"); name != "" {
		validation, err = readDNSProfile(name)
		if err != nil {
			webError(w, http.StatusBadRequest, err)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_, records, err := manualDNSRecords(ctx, domain, query.Get("target"), validation)
	if err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	webJSON(w, http.StatusOK, records)
}
