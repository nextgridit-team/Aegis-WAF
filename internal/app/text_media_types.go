package app

// text media type options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeTextMediaOptions(o *managedSignatureOptions) error {
	if o.TextMediaTypes == "" {
		o.TextMediaTypes = "on"
	}
	if o.TextMediaTypes != "on" && o.TextMediaTypes != "off" {
		return invalid("text media types must be on or off")
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeTextMediaOptions) }
