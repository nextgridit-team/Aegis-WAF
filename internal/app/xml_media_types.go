package app

// XML media type options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeXMLMediaOptions(o *managedSignatureOptions) error {
	if o.XMLMediaTypes == "" {
		o.XMLMediaTypes = "on"
	}
	if o.XMLMediaTypes != "on" && o.XMLMediaTypes != "off" {
		return refused("xml media types must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures." + "xml_media_types", Received: o.XMLMediaTypes, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeXMLMediaOptions) }
