// Package benchdata pins publicly available WAF benchmark splits.
package benchdata

const Revision = "424c6e1c1951570473d9d6c0227eaaac6fdd6d02"

type File struct {
	Path   string
	Size   int64
	SHA256 string
}

// Files returns a fresh copy so callers can filter splits independently.
func Files() []File {
	return []File{
		{"OriginalDataSets/csic_2010/anomalousTrafficTest.txt", 15734523, "12fa4f0d496ceb859bb2652abf7f0f0ed8c59e1d9ce501b8a9a0ef38a625c046"},
		{"OriginalDataSets/csic_2010/normalTrafficTest.txt", 20151204, "f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089"},
		{"OriginalDataSets/csic_2010/normalTrafficTraining.txt", 20148988, "d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63"},
		{"OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_test.txt", 42041312, "f1b79ffbe51b271a55545fb4caf1f4edd97e3514a835ade64f875245a9bb4116"},
		{"OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_train.txt", 40658137, "b4e85e85a315eb522f5175e11ed0d35d0e0aab5cd41c4618102b624772692a86"},
	}
}
