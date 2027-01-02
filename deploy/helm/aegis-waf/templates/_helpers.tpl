{{/*
Chart helpers. Resource names match deploy/kubernetes.
*/}}

{{- define "aegis-waf.image" -}}
{{- printf "%s:%s" .Values.image.repository .Values.image.tag -}}
{{- end -}}

{{- define "aegis-waf.postgresImage" -}}
{{- printf "%s:%s" .Values.postgres.image.repository .Values.postgres.image.tag -}}
{{- end -}}

{{- define "aegis-waf.secretName" -}}
{{- default "aegis-waf-secrets" .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "aegis-waf.externalDatabaseWait" -}}
{{- $parsed := urlParse .Values.externalDatabase.url -}}
{{- $port := "5432" -}}
{{- if regexMatch "^(.+):[0-9]+$" (default "" $parsed.host) -}}
{{- $port = splitList ":" $parsed.host | last -}}
{{- end -}}
{{- printf "%s %s" $parsed.hostname $port -}}
{{- end -}}

{{- define "aegis-waf.validate" -}}
{{- if .Values.postgres.enabled -}}
  {{- if .Values.externalDatabase.url -}}
    {{- fail "externalDatabase.url is set while postgres.enabled is true: set postgres.enabled=false to use an existing database, or clear externalDatabase.url to keep the bundled PostgreSQL." -}}
  {{- end -}}
{{- else -}}
  {{- if not .Values.secrets.existingSecret -}}
    {{- if not .Values.externalDatabase.url -}}
      {{- fail "postgres.enabled is false: set externalDatabase.url to an existing PostgreSQL URL, or set secrets.existingSecret to a Secret that holds database_url." -}}
    {{- end -}}
    {{- if not (or (hasPrefix "postgres://" .Values.externalDatabase.url) (hasPrefix "postgresql://" .Values.externalDatabase.url)) -}}
      {{- fail (printf "externalDatabase.url must start with postgres:// or postgresql:// (got %q)" (trunc 40 .Values.externalDatabase.url)) -}}
    {{- end -}}
    {{- $authority := index (splitList "/" (regexReplaceAll "^postgres(ql)?://" .Values.externalDatabase.url "")) 0 -}}
    {{- if contains "@" $authority -}}
      {{- $authority = last (splitList "@" $authority) -}}
    {{- end -}}
    {{- $port := "" -}}
    {{- if hasPrefix "[" $authority -}}
      {{- $host := regexFind "^\\[[^\\]]*\\]" $authority -}}
      {{- if not $host -}}
        {{- fail (printf "externalDatabase.url host is not valid (got %q): put an IPv6 address in brackets, for example [2001:db8::1]:5432" (trunc 60 $authority)) -}}
      {{- end -}}
      {{- $suffix := trimPrefix $host $authority -}}
      {{- if hasPrefix ":" $suffix -}}
        {{- $port = trimPrefix ":" $suffix -}}
      {{- else if ne $suffix "" -}}
        {{- fail (printf "externalDatabase.url host is not valid (got %q): use host or host:port, with IPv6 addresses in brackets" (trunc 60 $authority)) -}}
      {{- end -}}
    {{- else if contains ":" $authority -}}
      {{- $parts := splitList ":" $authority -}}
      {{- if or (ne (len $parts) 2) (eq (index $parts 1) "") -}}
        {{- fail (printf "externalDatabase.url host is not valid (got %q): use host or host:port, with IPv6 addresses in brackets" (trunc 60 $authority)) -}}
      {{- end -}}
      {{- $port = index $parts 1 -}}
    {{- end -}}
    {{- if ne $port "" -}}
      {{- if not (regexMatch "^[0-9]+$" $port) -}}
        {{- fail (printf "externalDatabase.url port %q must be a number between 1 and 65535" (trunc 20 $port)) -}}
      {{- end -}}
      {{- if or (not (regexMatch "^[0-9]{1,5}$" $port)) (lt (int $port) 1) (gt (int $port) 65535) -}}
        {{- fail (printf "externalDatabase.url port %s must be between 1 and 65535" (trunc 20 $port)) -}}
      {{- end -}}
    {{- end -}}
    {{- $parsed := urlParse .Values.externalDatabase.url -}}
    {{- if or (not $parsed.hostname) (not $parsed.path) -}}
      {{- fail "externalDatabase.url must name a host and a database, for example postgres://user:password@db.example.com:5432/aegis_waf?sslmode=verify-full" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $builtin := list "DATABASE_URL_FILE" "ENCRYPTION_KEY_FILE" "BOOTSTRAP_SECRET_FILE" "ENCRYPTION_KEY_ID" "HTTP_ADDR" "HTTPS_ADDR" "MANAGEMENT_ADDR" "TMPDIR" -}}
{{- $seen := dict -}}
{{- range $entry := .Values.extraEnv -}}
  {{- if has $entry.name $builtin -}}
    {{- fail (printf "extraEnv name %q is already set by the chart; remove it from extraEnv" $entry.name) -}}
  {{- end -}}
  {{- if hasKey $seen $entry.name -}}
    {{- fail (printf "extraEnv name %q appears more than once" $entry.name) -}}
  {{- end -}}
  {{- $_ := set $seen $entry.name true -}}
{{- end -}}
{{- if .Values.secrets.existingSecret -}}
  {{- $found := lookup "v1" "Secret" .Release.Namespace .Values.secrets.existingSecret -}}
  {{- if $found -}}
    {{- $required := list "database_url" "encryption_key" "bootstrap_secret" -}}
    {{- if .Values.postgres.enabled -}}
      {{- $required = append $required "postgres_password" -}}
    {{- end -}}
    {{- range $key := $required -}}
      {{- if not (hasKey (default dict $found.data) $key) -}}
        {{- fail (printf "secrets.existingSecret %q in namespace %s is missing key %q (required: %s)" .Values.secrets.existingSecret .Release.Namespace $key (join ", " $required)) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
