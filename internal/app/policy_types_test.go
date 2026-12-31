package app

type policyView struct {
	ID           int64              `json:"id"`
	Revision     int64              `json:"revision"`
	Spec         policySpec         `json:"spec"`
	Applications []policyAssignment `json:"applications"`
}
