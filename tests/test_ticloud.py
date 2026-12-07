import pytest
import requests
from datetime import datetime, timedelta
from unittest import mock
from ReversingLabs.SDK.ticloud import TiCloudAPI, FileReputation, AVScanners, FileAnalysis, FileAnalysisNonMalicious, \
	AdvancedSearch, RHA1FunctionalSimilarity, RHA1Analytics, URIStatistics, URIIndex, FileDownload, \
	URLThreatIntelligence, AnalyzeURL, DomainThreatIntelligence, IPThreatIntelligence, FileUpload, DeleteFile, \
	ReanalyzeFile, DataChangeSubscription, DynamicAnalysis, CertificateIndex, RansomwareIndicators, NewMalwareFilesFeed, \
	NewMalwareURIFeed, ImpHashSimilarity, YARAHunting, YARARetroHunting, TAXIIFeed, CustomerUsage, \
	NetworkReputation, FileReputationUserOverride, NetworkReputationUserOverride, \
	VerticalFeedsStatistics, VerticalFeedsSearch, IocDataRetrieval, CertificateAnalytics, CertificateThumbprintSearch, \
	NewMalwarePlatformFiltered, NewFilesFirstScan, NewFilesFirstAndRescan, FilesWithDetectionChanges, \
	MWPChangeEventsFeed, CvesExploitedInTheWild, NewExploitOrCveSamplesFoundInWildHourly, \
	NewExploitAndCveSamplesFoundInWildDaily, NewWhitelistedFiles, ChangesWhitelistedFiles, SupplyChainIoCFeed, \
	CLASSIFICATIONS, AVAILABLE_PLATFORMS, RHA1_TYPE_MAP, \
	resolve_hash_type, calculate_hash, NotFoundError
from ReversingLabs.SDK.helper import WrongInputError, BadGatewayError, DEFAULT_USER_AGENT

MD5 = "512fca9e83c47fd9c36aa7d50a856396"
SHA1 = "5377d0ed664246a604363f90a2764aa10fa63ad0"
SHA256 = "00f8cd09187d311707b52a1c52018e7cfb5f2f78e47bf9200f16281098741422"
HOST = "https://example.com"
USERNAME = "username"
PASSWORD = "password"

EXPECTED_PLATFORMS = ("windows7", "windows10", "macos11", "windows11", "linux", "android12")
EXPECTED_RHA1_TYPES = {
	"PE": "pe01",
	"PE+": "pe01",
	"PE16": "pe01",
	"PE32": "pe01",
	"PE32+": "pe01",
	"MachO32 Big": "macho01",
	"MachO32 Little": "macho01",
	"MachO64 Big": "macho01",
	"MachO64 Little": "macho01",
	"ELF32 Big": "elf01",
	"ELF32 Little": "elf01",
	"ELF64 Big": "elf01",
	"ELF64 Little": "elf01"
}


def test_calculate_hash():
	test_url = "https://some.url.com/document.xml"

	assert calculate_hash(test_url, "sha1") == "6f87faff4a44a3a97827ce42233c58104e9411e0"


def test_classifications():
	assert "KNOWN" in CLASSIFICATIONS, "Are you sure that KNOWN should be removed from allowed classifications?"
	assert "GOODWARE" not in CLASSIFICATIONS, "Are you sure that GOODWARE should be in allowed classifications?"


def test_platforms():
	assert "macos_11" not in AVAILABLE_PLATFORMS, "Did we start using macos_11 in cloud classifications?"

	for platform in EXPECTED_PLATFORMS:
		assert platform in AVAILABLE_PLATFORMS, "Are you sure some of the existing platforms needs to be removed?"


def test_rha1_types():
	for rha1_type in EXPECTED_RHA1_TYPES:
		assert rha1_type in RHA1_TYPE_MAP, "Are you sure some of the existing RHA1 types need to be changed or removed?"


def test_ticloud_object():
	valid_host = "some.host"
	invalid_host = "http://some.host"
	username = "u/username"
	password = "password"

	cloud_obj = TiCloudAPI(
		host=valid_host,
		username=username,
		password=password
	)

	assert cloud_obj._host == f"https://{valid_host}"

	with pytest.raises(WrongInputError, match=r"Unsupported protocol definition"):
		TiCloudAPI(host=invalid_host, username=username, password=password)

	resp = requests.Response()
	resp.status_code = 502

	with pytest.raises(BadGatewayError) as e:
		cloud_obj._raise_on_error(response=resp)
		assert e.value.response_object, "The _raise_on_error method did not assign the response object."


def test_hash_resolving():
	same_hash_types = [
		"5377d0ed664246a604363f90a2764aa10fa63ad0",
		"21841b32c6165b27dddbd4d6eb3a672defe54271",
		"efabc8b39de9d1f136abc48dc6e47f30a2ce9245"
	]
	various_hash_types = [
		"5377d0ed664246a604363f90a2764aa10fa63ad0",
		"00f8cd09187d311707b52a1c52018e7cfb5f2f78e47bf9200f16281098741422",
		"512fca9e83c47fd9c36aa7d50a856396"
	]

	assert resolve_hash_type(sample_hashes=same_hash_types) == "sha1"

	with pytest.raises(WrongInputError, match=r"Hash on position 1 is a/an sha256"):
		resolve_hash_type(sample_hashes=various_hash_types)


@pytest.fixture
def requests_mock(request):
	with mock.patch('ReversingLabs.SDK.ticloud.requests', autospec=True) as requests_module_mock:
		session_mock = mock.Mock()
		requests_module_mock.Session.return_value = session_mock

		if request.instance:
			for name in dir(request.instance):
				if name.startswith("__"):
					continue
				try:
					attr = getattr(request.instance, name)
					if isinstance(attr, TiCloudAPI):
						attr._session = session_mock
				except Exception:
					pass

		yield requests_module_mock


@pytest.fixture
def file_type_mock():
	with mock.patch("ReversingLabs.SDK.ticloud.get_rha1_type", autospec=True) as file_type_mock:
		yield file_type_mock


class TestFileReputation:
	password = "password"

	@classmethod
	def setup_class(cls):
		cls.file_reputation = FileReputation(HOST, USERNAME, PASSWORD)

	def test_wrong_input_hash(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"Only hash string or list of hash strings are allowed"):
			self.file_reputation.get_file_reputation(123)

		with pytest.raises(WrongInputError, match=r"The given hash input string is not a valid hexadecimal value."):
			self.file_reputation.get_file_reputation([123, 456])

		assert not requests_mock.Session.return_value.get.called

	def test_request_single_hash(self, requests_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200
		self.file_reputation.get_file_reputation(SHA1)

		expected_url = (f"{HOST}/api/databrowser/malware_presence/query/sha1/{SHA1}?extended=true&"
						f"show_hashes=true&format=json")

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.file_reputation.__class__.__name__} get_file_reputation"},
			params=None
		)

	def test_request_multiple_hashes(self, requests_mock):
		requests_mock.Session.return_value.post.return_value.status_code = 200
		hashes = [SHA1] * 3

		self.file_reputation.get_file_reputation(hashes)

		expected_url = f"{HOST}/api/databrowser/malware_presence/bulk_query/json?extended=true&show_hashes=true"

		expected_payload = {"rl": {"query": {"hash_type": "sha1", "hashes": hashes}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			json=expected_payload,
			data=None,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.file_reputation.__class__.__name__} get_file_reputation"},
			params=None
		)

	def test_error_status_code(self, requests_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 404

		with pytest.raises(NotFoundError):
			self.file_reputation.get_file_reputation(SHA1)


class TestFileReputationUserOverride:
	@classmethod
	def setup_class(cls):
		cls.override = FileReputationUserOverride(HOST, USERNAME, PASSWORD)

	def test_list_active(self, requests_mock):
		hash_type = "sha1"
		self.override.list_active_overrides(
			hash_type=hash_type
		)

		expected_url = f"{HOST}/api/databrowser/malware_presence/user_override/list_hashes/{hash_type}?format=json"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.override.__class__.__name__} list_active_overrides"},
			params=None
		)

	def test_override(self, requests_mock):
		override_samples = [
			{
				"sha1": SHA1,
				"sha256": SHA256,
				"md5": MD5,
				"classification": "SUSPICIOUS"
			}
		]

		remove_override = [
			{
				"sha1": SHA1,
				"sha256": SHA256,
				"md5": MD5
			}
		]

		self.override.override_classification(
			override_samples=override_samples,
			remove_override=remove_override
		)

		expected_url = f"{HOST}/api/databrowser/malware_presence/user_override/json"
		post_json = {"rl": {"query": {"override_samples": override_samples, "remove_override": remove_override}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			json=post_json,
			data=None,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.override.__class__.__name__} override_classification"},
			params=None
		)


class TestNetworkReputationUserOverride:
	@classmethod
	def setup_class(cls):
		cls.override = NetworkReputationUserOverride(HOST, USERNAME, PASSWORD)

	def test_list_overrides(self, requests_mock):
		self.override.list_overrides()

		expected_url = f"{HOST}/api/networking/user_override/v1/query/list_overrides"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.override.__class__.__name__} list_overrides"},
			params={"format": "json", "next_network_location": None, "type": "url"}
		)

	def test_list_overrides_type(self, requests_mock):
		self.override.list_overrides(next_page_sha1=SHA1, location_type="ip")

		expected_url = f"{HOST}/api/networking/user_override/v1/query/list_overrides"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.override.__class__.__name__} list_overrides"},
			params={"format": "json", "next_network_location": SHA1, "type": "ip"}
		)

	def test_list_overrides_aggregated_type(self, requests_mock):
		get_mock = requests_mock.Session.return_value.get
		get_mock.return_value.status_code = 200
		get_mock.return_value.json.side_effect = [
			{"rl": {"user_override": {"network_locations": [{"network_location": "example.com"}],
									  "next_network_location": SHA1}}},
			{"rl": {"user_override": {"network_locations": [{"network_location": "example.org"}],
									  "next_network_location": None}}}
		]

		results = self.override.list_overrides_aggregated(location_type="domain")

		assert results == [{"network_location": "example.com"}, {"network_location": "example.org"}]
		assert get_mock.call_args.kwargs["params"] == {"format": "json", "next_network_location": SHA1,
													   "type": "domain"}

	def test_wrong_input(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"location_type parameter must be one of the following"):
			self.override.list_overrides(location_type="hash")

		with pytest.raises(WrongInputError, match=r"A maximum of 100 network locations can be sent in one request"):
			self.override.reputation_override(
				override_list=[{"network_location": "1.2.3.4", "type": "ip", "classification": "malicious"}] * 60,
				remove_overrides_list=[{"network_location": "5.6.7.8", "type": "ip"}] * 41
			)

		assert not requests_mock.Session.return_value.get.called
		assert not requests_mock.Session.return_value.post.called

	def test_override(self, requests_mock):
		override_list = [{
			'network_location': 'example_network_location',
			'type': 'url',
			'classification': 'SUSPICIOUS',
			'categories': ['list', 'of', 'arbitrary', 'categories']
		}]

		remove_list = [{
			'network_location': 'example_network_location',
			'type': 'url'
		}]

		self.override.reputation_override(
			override_list=override_list,
			remove_overrides_list=remove_list
		)

		expected_url = f"{HOST}/api/networking/user_override/v1/query/json"

		post_json = {"rl": {"query": {"user_override":
										  {"override_network_locations": override_list,
										   "remove_overrides": remove_list}, "response_format": "json"}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			json=post_json,
			data=None,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.override.__class__.__name__} reputation_override"},
			params=None
		)


class TestAVScanners:
	@classmethod
	def setup_class(cls):
		cls.av_scanners = AVScanners(HOST, USERNAME, PASSWORD)

	def test_wrong_input_hash(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"Only hash string or list of hash strings are allowed"):
			self.av_scanners.get_scan_results(123)

		with pytest.raises(WrongInputError, match=r"The given hash input string is not a valid hexadecimal value."):
			self.av_scanners.get_scan_results(f"{SHA1},{SHA1}")

		assert not requests_mock.get.called

	def test_single_hash(self, requests_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200

		self.av_scanners.get_scan_results(SHA1, historical_results=True)

		expected_url = f"{HOST}/api/xref/v2/query/sha1/{SHA1}?format=json&history=true"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.av_scanners.__class__.__name__} get_scan_results"},
			params=None
		)


class TestFileAnalysis:
	@classmethod
	def setup_class(cls):
		cls.rldata = FileAnalysis(HOST, USERNAME, PASSWORD)

	def test_wrong_input_hash(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"Only hash string or list of hash strings are allowed"):
			self.rldata.get_analysis_results(123)

		assert not requests_mock.get.called

	def test_bulk_query(self, requests_mock):
		requests_mock.Session.return_value.post.return_value.status_code = 200

		self.rldata.get_analysis_results([SHA256, SHA256])

		expected_url = f"{HOST}/api/databrowser/rldata/bulk_query/json"

		post_json = {"rl": {"query": {"hash_type": "sha256", "hashes": [SHA256, SHA256]}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.rldata.__class__.__name__} get_analysis_results"},
			params=None,
			json=post_json,
			data=None
		)


class TestFileAnalysisNonMalicious:
	@classmethod
	def setup_class(cls):
		cls.rldata_nonmal = FileAnalysisNonMalicious(HOST, USERNAME, PASSWORD)

	def test_wrong_input_hash(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"The given hash input string is not a valid hexadecimal value."):
			self.rldata_nonmal.get_analysis_results(123)

		assert not requests_mock.get.called

	def test_single_query(self, requests_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200

		self.rldata_nonmal.get_analysis_results(SHA1)

		expected_url = f"{HOST}/api/databrowser/rldata/goodware/query/sha1/{SHA1}"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.rldata_nonmal.__class__.__name__} get_analysis_results"},
			params={"format": "json"}
		)


class TestRHA1FunctionalSimilarity:
	hash = "21841b32c6165b27dddbd4d6eb3a672defe54271"

	@classmethod
	def setup_class(cls):
		cls.rha1 = RHA1FunctionalSimilarity(HOST, USERNAME, PASSWORD)

	def test_wrong_input_hash(self, requests_mock):
		with pytest.raises(WrongInputError,
						   match=r"Only hash strings of the following types are allowed as input values:"):
			self.rha1.get_similar_hashes(SHA256)

		assert not requests_mock.get.called

	def test_single_query(self, requests_mock, file_type_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200
		file_type_mock.return_value = "pe01"

		self.rha1.get_similar_hashes(self.hash, extended_results=True)

		expected_url = f"{HOST}/api/group_by_rha1/v1/query/pe01/{self.hash}?format=json&limit=1000&extended=true"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.rha1.__class__.__name__} get_similar_hashes"},
			params=None
		)


class TestRHA1Analytics:
	hash = "21841b32c6165b27dddbd4d6eb3a672defe54271"

	@classmethod
	def setup_class(cls):
		cls.rha1 = RHA1Analytics(HOST, USERNAME, PASSWORD)

	def test_wrong_input_hash(self, requests_mock):
		with pytest.raises(WrongInputError,
						   match=r"Only hash strings of the following types are allowed as input values:"):
			self.rha1.get_rha1_analytics(SHA256)

		assert not requests_mock.get.called

	def test_single_query(self, requests_mock, file_type_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200
		file_type_mock.return_value = "pe01"

		self.rha1.get_rha1_analytics(self.hash, extended_results=True)

		expected_url = f"{HOST}/api/rha1/analytics/v1/query/pe01/{self.hash}?format=json&extended=true"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.rha1.__class__.__name__} get_rha1_analytics"},
			params=None
		)


class TestURIStatistics:
	test_url = "https://www.softpedia.com/get/Office-tools/Text-editors/Sublime-Text.shtml"

	@classmethod
	def setup_class(cls):
		cls.uristats = URIStatistics(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200

		self.uristats.get_uri_statistics(self.test_url)

		expected_url = f"{HOST}/api/uri/statistics/uri_state/sha1/0164af1f2e83a7411a3c8cfd02b1424156a21b6b?format=json"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.uristats.__class__.__name__} get_uri_statistics"},
			params=None
		)


class TestURIIndex:
	test_url = "https://www.softpedia.com/get/Office-tools/Text-editors/Sublime-Text.shtml"

	@classmethod
	def setup_class(cls):
		cls.uri_index = URIIndex(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"Only a single email address, URL, DNS name or IPv4 string is "
												  r"allowed as the uri_input parameter."):
			self.uri_index.get_uri_index(123)

	def test_single_query(self, requests_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200

		self.uri_index.get_uri_index(self.test_url, classification="MALICIOUS",
									 page_sha1="21841b32c6165b27dddbd4d6eb3a672defe54271")

		expected_url = (
			f"{HOST}/api/uri_index/v1/query/0164af1f2e83a7411a3c8cfd02b1424156a21b6b/21841b32c6165b27dddbd4d6eb3a672defe54271?"
			f"format=json&classification=MALICIOUS")

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.uri_index.__class__.__name__} get_uri_index"},
			params=None
		)


class TestAdvancedSearch:
	@classmethod
	def setup_class(cls):
		cls.adv_search = AdvancedSearch(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self, requests_mock):
		with pytest.raises(WrongInputError,
						   match=r"records_per_page parameter must be integer with value between 1 and 10000"):
			self.adv_search.search("search_query", records_per_page=12000)

		with pytest.raises(WrongInputError, match=r"Sorting criteria must be one of the following options"):
			self.adv_search.search("search_query", sorting_criteria="wrong", sorting_order="also_wrong")

		assert not requests_mock.post.called

	def test_single_query(self, requests_mock):
		requests_mock.Session.return_value.post.return_value.status_code = 200

		self.adv_search.search(query_string="av-count:5 available:TRUE", sorting_criteria="sha1", sorting_order="desc",
							   page_number=2, records_per_page=5)

		expected_url = f"{HOST}/api/search/v1/query"

		post_json = {"query": "av-count:5 available:TRUE", "page": 2, "records_per_page": 5, "format": "json",
					 "sort": "sha1 desc"}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.adv_search.__class__.__name__} search"},
			params=None,
			json=post_json,
			data=None
		)


	def test_lastseen_sorting(self, requests_mock):
		requests_mock.Session.return_value.post.return_value.status_code = 200

		self.adv_search.search(query_string="av-count:5", sorting_criteria="lastseen", sorting_order="desc")

		post_json = {"query": "av-count:5", "page": 1, "records_per_page": 10000, "format": "json",
					 "sort": "lastseen desc"}

		requests_mock.Session.return_value.post.assert_called_with(
			url=f"{HOST}/api/search/v1/query",
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.adv_search.__class__.__name__} search"},
			params=None,
			json=post_json,
			data=None
		)

	def test_aggregated_continuation(self, requests_mock):
		post_mock = requests_mock.Session.return_value.post
		post_mock.return_value.status_code = 200
		post_mock.return_value.json.side_effect = [
			{"rl": {"web_search_api": {"entries": [{"sha1": "a"}], "more_pages": True, "next_page": 2}}},
			{"rl": {"web_search_api": {"entries": [{"sha1": "b"}], "more_pages": False,
									   "last_search_date": "2026-11-01"}}},
			{"rl": {"web_search_api": {"entries": [{"sha1": "c"}], "more_pages": False, "end_of_dataset": True}}}
		]

		results = self.adv_search.search_aggregated(query_string="av-count:5", records_per_page=1)

		assert results == [{"sha1": "a"}, {"sha1": "b"}, {"sha1": "c"}]
		assert post_mock.call_args_list[1].kwargs["json"]["page"] == 2
		assert post_mock.call_args.kwargs["json"]["query"] == "(av-count:5) AND firstseen:[* TO 2026-11-01T23:59:59Z]"
		assert post_mock.call_args.kwargs["json"]["page"] == 1

	def test_aggregated_stops_without_last_search_date(self, requests_mock):
		post_mock = requests_mock.Session.return_value.post
		post_mock.return_value.status_code = 200
		post_mock.return_value.json.side_effect = [
			{"rl": {"web_search_api": {"entries": [{"sha1": "a"}], "more_pages": False}}}
		]

		results = self.adv_search.search_aggregated(query_string="av-count:5")

		assert results == [{"sha1": "a"}]
		assert post_mock.call_count == 1

	def test_aggregated_max_results(self, requests_mock):
		post_mock = requests_mock.Session.return_value.post
		post_mock.return_value.status_code = 200
		post_mock.return_value.json.side_effect = [
			{"rl": {"web_search_api": {"entries": [{"sha1": "a"}, {"sha1": "b"}], "more_pages": True,
									   "next_page": 2}}}
		]

		results = self.adv_search.search_aggregated(query_string="av-count:5", records_per_page=2, max_results=1)

		assert results == [{"sha1": "a"}]
		assert post_mock.call_count == 1

	def test_aggregated_repeated_last_search_date(self, requests_mock):
		post_mock = requests_mock.Session.return_value.post
		post_mock.return_value.status_code = 200
		post_mock.return_value.json.return_value = {
			"rl": {"web_search_api": {"entries": [], "more_pages": False, "last_search_date": "2026-11-01"}}
		}

		with pytest.warns(UserWarning, match=r"same last_search_date twice"):
			self.adv_search.search_aggregated(query_string="av-count:5")

		assert post_mock.call_count == 2

	def test_aggregated_json_query_no_continuation(self, requests_mock):
		post_mock = requests_mock.Session.return_value.post
		post_mock.return_value.status_code = 200
		post_mock.return_value.json.return_value = {
			"rl": {"web_search_api": {"entries": [], "more_pages": False, "last_search_date": "2026-11-01"}}
		}

		with pytest.warns(UserWarning, match=r"can only be continued for string queries"):
			self.adv_search.search_aggregated(query_string=[{"name": "av-count", "criteria": "eq", "value": 5}])

		assert post_mock.call_count == 1

	def test_aggregated_max_result_depth(self, requests_mock):
		post_mock = requests_mock.Session.return_value.post
		post_mock.return_value.status_code = 200
		post_mock.return_value.json.side_effect = [
			{"rl": {"web_search_api": {"entries": [{"sha1": str(page)}], "more_pages": True,
									   "next_page": page + 1}}} for page in range(1, 11)
		]

		with pytest.warns(UserWarning, match=r"maximum result depth of 100000 records"):
			self.adv_search.search_aggregated(query_string="av-count:5")

		assert post_mock.call_count == 10

class TestFileDownload:
	@classmethod
	def setup_class(cls):
		cls.download = FileDownload(HOST, USERNAME, PASSWORD)

	def test_status(self, requests_mock):
		requests_mock.Session.return_value.post.return_value.status_code = 200

		self.download.get_download_status(SHA1)

		expected_url = f"{HOST}/api/spex/download/v2/status/bulk_query/json?format=json"

		post_json = {"rl": {"query": {"hash_type": "sha1", "hashes": [SHA1]}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.download.__class__.__name__} get_download_status"},
			params=None,
			json=post_json,
			data=None
		)

	def test_download(self, requests_mock):
		requests_mock.Session.return_value.get.return_value.status_code = 200

		self.download.download_sample(SHA1)

		expected_url = f"{HOST}/api/spex/download/v2/query/sha1/{SHA1}"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.download.__class__.__name__} download_sample"},
			params=None
		)


class TestURLThreatIntelligence:
	test_url = "https://www.softpedia.com/get/Office-tools/Text-editors/Sublime-Text.shtml"

	@classmethod
	def setup_class(cls):
		cls.url_ti = URLThreatIntelligence(HOST, USERNAME, PASSWORD)

	def test_single_url_query(self, requests_mock):
		self.url_ti.get_url_report(self.test_url)

		expected_url = f"{HOST}/api/networking/url/v1/report/query/json"

		post_json = {"rl": {
			"query": {"url": "https://www.softpedia.com/get/Office-tools/Text-editors/Sublime-Text.shtml",
					  "response_format": "json", "private": False}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.url_ti.__class__.__name__} get_url_report"},
			params=None,
			json=post_json,
			data=None
		)

	def test_multiple_urls_queries(self, requests_mock):
		list_test_urls = [self.test_url] * 3

		self.url_ti.get_url_report(list_test_urls)

		expected_url = f"{HOST}/api/networking/url/v1/report/bulk_query/json"

		post_json = {"rl": {
			"query": {"urls": list_test_urls,
					  "response_format": "json", "private": False}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.url_ti.__class__.__name__} get_url_report"},
			params=None,
			json=post_json,
			data=None
		)

class TestAnalyzeURL:
	test_url = "https://www.softpedia.com/get/Office-tools/Text-editors/Sublime-Text.shtml"

	@classmethod
	def setup_class(cls):
		cls.analyze_url = AnalyzeURL(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.analyze_url.submit_url(url_input=self.test_url)

		expected_url = f"{HOST}/api/networking/url/v1/analyze/query/json"

		post_json = {"rl": {
			"query": {"url": "https://www.softpedia.com/get/Office-tools/Text-editors/Sublime-Text.shtml",
					  "response_format": "json"}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.analyze_url.__class__.__name__} submit_url"},
			params=None,
			json=post_json,
			data=None
		)


class TestDomainThreatIntelligence:
	domain = "some.test.domain"

	@classmethod
	def setup_class(cls):
		cls.domain_ti = DomainThreatIntelligence(HOST, USERNAME, PASSWORD)

	def test_single_domain_query(self, requests_mock):
		self.domain_ti.get_domain_report(self.domain)

		expected_url = f"{HOST}/api/networking/domain/report/v1/query/json"

		post_json = {"rl": {"query": {"domain": "some.test.domain", "response_format": "json"}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.domain_ti.__class__.__name__} get_domain_report"},
			params=None,
			json=post_json,
			data=None
		)

	def test_multiple_domains_query(self, requests_mock):
		list_test_domains = [self.domain] * 3

		self.domain_ti.get_domain_report(list_test_domains)

		expected_url = f"{HOST}/api/networking/domain/report/v1/bulk_query/json"

		post_json = {"rl": {"query": {"domains": list_test_domains, "response_format": "json"}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.domain_ti.__class__.__name__} get_domain_report"},
			params=None,
			json=post_json,
			data=None
		)

class TestIPThreatIntelligence:
	ip = "1.1.1.1"

	@classmethod
	def setup_class(cls):
		cls.ip_ti = IPThreatIntelligence(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"ip_address_input parameter must be string."):
			self.ip_ti.get_ip_report(ip_address_input=1.1)

		assert not requests_mock.post.called

	def test_single_ip_query(self, requests_mock):
		self.ip_ti.get_ip_report(ip_address_input=self.ip)

		expected_url = f"{HOST}/api/networking/ip/report/v1/query/json"

		post_json = {"rl": {"query": {"ip": "1.1.1.1", "response_format": "json"}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ip_ti.__class__.__name__} get_ip_report"},
			params=None,
			json=post_json,
			data=None
		)

	def test_multiple_ips_query(self, requests_mock):
		list_test_ips = [self.ip] * 3

		self.ip_ti.get_ip_report(ip_address_input=list_test_ips)

		expected_url = f"{HOST}/api/networking/ip/report/v1/bulk_query/json"

		post_json = {"rl": {"query": {"ips": list_test_ips, "response_format": "json"}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ip_ti.__class__.__name__} get_ip_report"},
			params=None,
			json=post_json,
			data=None
		)

class TestFileUpload:
	@classmethod
	def setup_class(cls):
		cls.upload = FileUpload(HOST, USERNAME, PASSWORD)

	def test_upload_meta(self, requests_mock):
		self.upload._FileUpload__upload_meta(
			url="https://mock.url",
			sample_name="test_name",
			sample_domain="test_domain",
			subscribe="data_change",
			archive_passwords=None
		)

		expected_url = "https://mock.url/meta"
		params = {"subscribe": "data_change"}
		meta_xml = ("<rl><properties><property><name>file_name</name><value>test_name</value></property></properties>"
					"<domain>test_domain</domain></rl>")

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.upload.__class__.__name__} __upload_meta"},
			params=params,
			json=None,
			data=meta_xml
		)

	def test_upload_file(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"file_handle parameter must be a file open in 'rb' mode"):
			self.upload.upload_sample_from_file(file_handle="aaa")

	def test_upload_meta_archive(self, requests_mock):
		self.upload._FileUpload__upload_meta(
			url="https://mock.url",
			sample_name="test_name",
			sample_domain="test_domain",
			subscribe="data_change",
			archive_passwords=["password_test", "infected", "1234"]
		)

		expected_url = "https://mock.url/meta"
		params = {"subscribe": "data_change"}
		meta_xml = ("<rl><properties><property><name>file_name</name><value>test_name</value></property></properties>"
					"<domain>test_domain</domain><archive><archive_passwords><password>password_test</password>"
					"<password>infected</password><password>1234</password></archive_passwords></archive></rl>")

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.upload.__class__.__name__} __upload_meta"},
			params=params,
			json=None,
			data=meta_xml
		)

class TestDeleteFile:
	@classmethod
	def setup_class(cls):
		cls.delete_file = DeleteFile(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.delete_file.delete_samples(SHA1, delete_on=1234567)

		expected_url = f"{HOST}/api/delete/sample/v1/query/sha1/{SHA1}?delete_on=1234567"

		requests_mock.Session.return_value.delete.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.delete_file.__class__.__name__} delete_samples"},
			json=None
		)


class TestReanalyzeFile:
	@classmethod
	def setup_class(cls):
		cls.reanalyze = ReanalyzeFile(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.reanalyze.reanalyze_samples(SHA1)

		expected_url = f"{HOST}/api/rescan/v1/query/sha1/{SHA1}"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.reanalyze.__class__.__name__} reanalyze_samples"},
			params=None
		)


class TestDataChangeSubscription:
	@classmethod
	def setup_class(cls):
		cls.data_change = DataChangeSubscription(HOST, USERNAME, PASSWORD)

	def test_subscribe(self, requests_mock):
		self.data_change.subscribe([SHA1, SHA1])

		expected_url = f"{HOST}/api/subscription/data_change/v1/bulk_query/subscribe/json"

		post_json = {"rl": {"query": {"hash_type": "sha1", "hashes": [SHA1, SHA1]}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.data_change.__class__.__name__} __subscription_action"},
			params=None,
			json=post_json,
			data=None
		)

	def test_unsubscribe(self):
		with pytest.raises(WrongInputError, match=r"All hashes in the list must be of the same type."):
			self.data_change.unsubscribe(hashes=[SHA1, SHA256])

	def test_pull_from_feed(self):
		with pytest.raises(WrongInputError, match=r"events parameter must be a list of strings"):
			self.data_change.pull_from_feed(events="event1,event2")

	def test_continuous_data_change_feed(self):
		with pytest.raises(WrongInputError, match=r"If the timestamp time_format is used, time_value parameter must be a Unix"):
			self.data_change.continuous_data_change_feed(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"If the utc time_format is used, time_value parameter must be written in the"):
			self.data_change.continuous_data_change_feed(time_format="utc", time_value="12345678")


class TestDynamicAnalysis:
	@classmethod
	def setup_class(cls):
		cls.da = DynamicAnalysis(HOST, USERNAME, PASSWORD)

	def test_detonate_file(self, requests_mock):
		self.da.detonate_sample(
			sample_hash=SHA1,
			platform="windows10",
			internet_simulation=True,
			sample_name="sample_name"
		)

		expected_url = f"{HOST}/api/dynamic/analysis/analyze/v1/query/json"

		post_json = {"rl": {"platform": "windows10", "response_format": "json", "sha1": SHA1,
							"optional_parameters": "internet_simulation=true, sample_name=sample_name"}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.da.__class__.__name__} __detonate"},
			params=None,
			json=post_json,
			data=None
		)

	def test_file_analysis_results(self, requests_mock):
		self.da.get_dynamic_analysis_results(sample_hash=SHA1, latest=True)

		expected_url = f"{HOST}/api/dynamic/analysis/report/v1/query/sha1/{SHA1}/latest?format=json"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.da.__class__.__name__} get_dynamic_analysis_results"},
			params=None
		)

	def test_url_analysis_results(self):
		with pytest.raises(WrongInputError, match=r"analysis_id parameter must be string."):
			self.da.get_dynamic_analysis_results(url_sha1=SHA1, analysis_id=123)


class TestCertificateIndex:
	@classmethod
	def setup_class(cls):
		cls.ci = CertificateIndex(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.ci.get_certificate_information(SHA1, classification="MALICIOUS", next_page_hash=SHA1)

		expected_url = (f"{HOST}/api/certificate/index/v1/query/thumbprint/{SHA1}/page/{SHA1}"
						f"?format=json&extended=true&limit=100&classification=MALICIOUS")

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ci.__class__.__name__} get_certificate_information"},
			params=None
		)


class TestRansomwareIndicators:
	@classmethod
	def setup_class(cls):
		cls.rf = RansomwareIndicators(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.rf.get_indicators(
			hours_back=3,
			indicator_types=['ipv4', 'hash', 'domain', 'uri']
		)

		expected_url = f"{HOST}/api/public/v1/ransomware/indicators?withHealth=0&tagFormat=dict&" \
					   "hours=3&indicatorTypes=ipv4,hash,domain,uri&onlyFreemium=0"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.rf.__class__.__name__} get_indicators"},
			params=None
		)


class TestNewMalwareFilesFeed:
	@classmethod
	def setup_class(cls):
		cls.feed = NewMalwareFilesFeed(HOST, USERNAME, PASSWORD)

	def test_pull(self, requests_mock):
		self.feed.pull_with_timestamp(
			time_format="timestamp",
			time_value="1234567"
		)

		expected_url = f"{HOST}/api/feed/malware/detection/v1/query/timestamp/1234567?format=json&sample_available=false&limit=1000"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.feed.__class__.__name__} _pull_with_timestamp"},
			params=None
		)


class TestNewMalwareURIFeed:
	@classmethod
	def setup_class(cls):
		cls.feed = NewMalwareURIFeed(HOST, USERNAME, PASSWORD)

	def test_pull(self, requests_mock):
		self.feed.pull_latest()

		expected_url = f"{HOST}/api/feed/malware_uri/v1/query/latest?format=json"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.feed.__class__.__name__} pull_latest"},
			params=None
		)


class TestImpHashSimilarity:
	@classmethod
	def setup_class(cls):
		cls.imphash = ImpHashSimilarity(HOST, USERNAME, PASSWORD)

	def test_imphash(self, requests_mock):
		imphash = "abcdefg"

		self.imphash.get_imphash_index(imphash, next_page_sha1=SHA1)

		expected_url = f"{HOST}/api/imphash_index/v1/query/{imphash}/start_sha1/{SHA1}?format=json"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.imphash.__class__.__name__} get_imphash_index"},
			params=None
		)


class TestYARAHunting:
	@classmethod
	def setup_class(cls):
		cls.yara = YARAHunting(HOST, USERNAME, PASSWORD)

	def test_yara(self, requests_mock):
		self.yara.create_ruleset(
			ruleset_name="name",
			ruleset_text="ruleset_text"
		)

		post_json = {
			"ruleset_name": "name",
			"text": "ruleset_text"
		}

		expected_url = f"{HOST}/api/yara/admin/v1/ruleset"

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.yara.__class__.__name__} create_ruleset"},
			params=None,
			json=post_json,
			data=None
		)

	def test_wrong_ruleset_text(self, requests_mock):
		with pytest.raises(WrongInputError, match=r"ruleset_text parameter must be unicode string."):
			self.yara.create_ruleset(ruleset_name="name", ruleset_text=123)

		assert not requests_mock.Session.return_value.post.called


class TestYARARetroHunting:
	@classmethod
	def setup_class(cls):
		cls.yara = YARARetroHunting(HOST, USERNAME, PASSWORD)

	def test_enable_retro(self, requests_mock):
		ruleset_name = "name"

		self.yara.enable_retro_hunt(ruleset_name=ruleset_name)

		expected_url = f"{HOST}/api/yara/admin/v1/ruleset/enable-retro-hunt"

		post_json = {"ruleset_name": ruleset_name}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.yara.__class__.__name__} __retro_hunt_action"},
			params=None,
			json=post_json,
			data=None
		)


class TestTAXIIFeed:
	@classmethod
	def setup_class(cls):
		cls.taxii = TAXIIFeed(HOST, USERNAME, PASSWORD)

	def test_get_objects_lite(self, requests_mock):
		self.taxii.get_objects(
			api_root="lite-root",
			collection_id="123456"
		)

		query_params = {
			"limit": 500,
			"added_after": None,
			"match[id]": None,
			"next": None
		}

		expected_url = f"{HOST}/api/taxii/lite-root/collections/123456/objects/"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.taxii.__class__.__name__} get_objects", "Accept": "application/taxii+json;version=2.1"},
			params=query_params
		)

	def test_get_objects_regular(self, requests_mock):
		self.taxii.get_objects(
			api_root="regular-root",
			collection_id="654321"
		)

		query_params = {
			"limit": 500,
			"added_after": None,
			"match[id]": None,
			"next": None
		}

		expected_url = f"{HOST}/api/taxii/regular-root/collections/654321/objects/"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.taxii.__class__.__name__} get_objects", "Accept": "application/taxii+json;version=2.1"},
			params=query_params
		)

class TestCustomerUsage:
	@classmethod
	def setup_class(cls):
		cls.usage = CustomerUsage(HOST, USERNAME, PASSWORD)

	def test_usage(self, requests_mock):
		self.usage.daily_usage(single_date="2024-07-03")

		expected_url = f"{HOST}/api/customer_usage/v1/usage/daily"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.usage.__class__.__name__} daily_usage"},
			params={"date": "2024-07-03", "format": "json", "from": None, "to": None}
		)


class TestNetworkReputation:
	@classmethod
	def setup_class(cls):
		cls.net_rep = NetworkReputation(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		locations = ["some.domain", "another.domain"]

		self.net_rep.get_network_reputation(
			network_locations=locations
		)

		expected_url = f"{HOST}/api/networking/reputation/v1/query/json"

		post_json = {"rl": {"query": {
			"network_locations": [{"network_location": "some.domain"}, {"network_location": "another.domain"}],
			"response_format": "json", "private": False}}}

		requests_mock.Session.return_value.post.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.net_rep.__class__.__name__} get_network_reputation"},
			params=None,
			json=post_json,
			data=None
		)

class TestVerticalFeedsStatistics:
	@classmethod
	def setup_class(cls):
		cls.verticalstats = VerticalFeedsStatistics(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"The all_time parameter can not be used together with weeks."):
			self.verticalstats.feed_query(
				category="financial",
				filter="counts",
				weeks=5,
				all_time=True
			)

	def test_query(self, requests_mock):
		self.verticalstats.feed_query(
			category="financial",
			filter="counts",
			weeks=5,
			all_time=False
		)

		expected_url = f"{HOST}/api/feed/malware/detection/family/v2/statistics/category/financial/counts"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.verticalstats.__class__.__name__} feed_query"},
			params={"format": "json", "weeks": 5}
		)


class TestVerticalFeedsSearch:
	@classmethod
	def setup_class(cls):
		cls.verticalsearch = VerticalFeedsSearch(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.verticalsearch.feed_query(time_format="timestamp", time_value="2024-05-15T22:12:32", family_name="aaa")

		with pytest.raises(WrongInputError, match=r"if utc is used, time_value needs to be in format 'YYYY-MM-DDThh:mm:ss'"):
			self.verticalsearch.feed_query(time_format="utc", time_value="12345678", family_name="aaa")

class TestIocDataRetrieval:
	@classmethod
	def setup_class(cls):
		cls.ioc_data_retrieval = IocDataRetrieval(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.ioc_data_retrieval._IocDataRetrieval__check_time_parameters_validness(
				time_format="timestamp",
				time_value="2024-05-15T22:12:32"
			)

		with pytest.raises(WrongInputError, match=r"if utc is used, time_value needs to be in format 'YYYY-MM-DDThh:mm:ss'"):
			self.ioc_data_retrieval._IocDataRetrieval__check_time_parameters_validness(
				time_format="utc",
				time_value="12345678"
			)

		with pytest.raises(WrongInputError, match=r"time_format parameter must be one of the following: 'timestamp' or 'utc'"):
			self.ioc_data_retrieval._IocDataRetrieval__check_time_parameters_validness(
				time_format="invalid",
				time_value="2024-05-15T22:12:32"
			)

		with pytest.raises(WrongInputError, match=r"Only the 'sample' and 'URL' are allowed as the IoC type value"):
			self.ioc_data_retrieval._IocDataRetrieval__check_parameter_validness(
				ioc_type="invalid",
			)

		with pytest.raises(WrongInputError, match=r"Limit must be a positive integer"):
			self.ioc_data_retrieval._IocDataRetrieval__check_parameter_validness(
				ioc_type="sample",
				limit=0
			)

		with pytest.raises(WrongInputError, match=r"Only these values \['MALICIOUS', 'SUSPICIOUS'\] are allowed as the classification value"):
			self.ioc_data_retrieval._IocDataRetrieval__check_parameter_validness(
				ioc_type="sample",
				classification="invalid"
			)

		with pytest.raises(WrongInputError, match=r"Threat level must be an integer value between 1 and 5 \(\[1..5\]\)"):
			self.ioc_data_retrieval._IocDataRetrieval__check_parameter_validness(
				ioc_type="sample",
				threat_level=0
			)

		with pytest.raises(WrongInputError, match=r"Only these values \('financial', 'ransomware', 'apt', 'exploit', 'retail',"
												  r" 'bots', 'healthcare'\) are allowed as the vertical value"):
			self.ioc_data_retrieval._IocDataRetrieval__check_parameter_validness(
				ioc_type="sample",
				vertical="invalid"
			)

		with pytest.raises(WrongInputError, match=r"Only these values \('Infostealer', 'Dropper', 'Spyware', 'Trojan',"
												  r" 'Backdoor', 'Dialer', 'Worm', 'Downloader', 'Keylogger', 'Adware', "
												  r"'Malware', 'Rogue', 'PUA', 'Packed', 'Exploit', 'Virus', 'Hacktool',"
												  r" 'Browser', 'Network', 'Rootkit', 'Phishing', 'Ransomware', 'Coinminer',"
												  r" 'Spam'\) are allowed as the malware type value"):
			self.ioc_data_retrieval._IocDataRetrieval__check_parameter_validness(
				ioc_type="sample",
				malware_type="invalid"
			)

		with pytest.raises(WrongInputError, match=r"Only these values \('ABAP', 'Android', 'AOL', 'Archive', 'Audio', 'Binary', "
												  r"'Blackberry', 'Boot', 'ByteCode', 'Console', 'Document', 'DOS', 'Email', "
												  r"'EPOC', 'Firmware', 'FreeBSD', 'Image', 'iOS', 'Linux', 'MacOS', 'Menuet',"
												  r" 'Novell', 'OS2', 'Package', 'Palm', 'Script', 'Shortcut', 'Solaris', 'SunOS', "
												  r"'Symbian', 'Text', 'Unix', 'Video', 'WebAssembly', 'Win32', 'Win64', 'WinCE'\) "
												  r"are allowed as the platform value"):
			self.ioc_data_retrieval._IocDataRetrieval__check_parameter_validness(
				ioc_type="sample",
				platform="invalid"
			)

	def test_summary(self, requests_mock):
		self.ioc_data_retrieval.get_ioc_summary(
			ioc_type="sample",
			time_format="utc",
			time_value="2024-05-15T22:12:32",
			limit=500,
			classification="malicious",
			threat_level=3,
			vertical="financial",
			malware_family="Zeus",
			malware_type="Trojan",
			threat_actor="APT28",
			sample_type="executable",
			platform="Win32"
		)

		expected_url = f"{HOST}/api/ioc/v1/query/sample/utc/2024-05-15T22:12:32/summary"

		expected_params = {
			"limit": 500,
			"classification": "MALICIOUS",
			"threat_level": 3,
			"vertical": "financial",
			"malware_family": "Zeus",
			"malware_type": "Trojan",
			"threat_actor": "APT28",
			"sample_type": "executable",
			"platform": "Win32"
		}

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ioc_data_retrieval.__class__.__name__} get_ioc_summary"},
			params=expected_params
		)

	def test_latest(self, requests_mock):
		self.ioc_data_retrieval.get_latest_iocs(
			ioc_type="sample",
			limit=500,
			classification="malicious",
			threat_level=3,
			vertical="financial",
			malware_family="Zeus",
			malware_type="Trojan",
			threat_actor="APT28",
			sample_type="executable",
			platform="Win32"
		)

		expected_url = f"{HOST}/api/ioc/v1/query/sample/latest"

		expected_params = {
			"limit": 500,
			"classification": "MALICIOUS",
			"threat_level": 3,
			"vertical": "financial",
			"malware_family": "Zeus",
			"malware_type": "Trojan",
			"threat_actor": "APT28",
			"sample_type": "executable",
			"platform": "Win32"
		}

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ioc_data_retrieval.__class__.__name__} get_latest_iocs"},
			params=expected_params
		)

	def test_latest_pagination(self, requests_mock):
		self.ioc_data_retrieval.get_latest_iocs(
			ioc_type="sample",
			limit=500,
			classification="malicious",
			threat_level=3,
			vertical="financial",
			malware_family="Zeus",
			malware_type="Trojan",
			threat_actor="APT28",
			sample_type="executable",
			platform="Win32",
			page_sha1="21841b32c6165b27dddbd4d6eb3a672defe54271"
		)

		expected_url = f"{HOST}/api/ioc/v1/query/sample/latest/page/21841b32c6165b27dddbd4d6eb3a672defe54271"

		expected_params = {
			"limit": 500,
			"classification": "MALICIOUS",
			"threat_level": 3,
			"vertical": "financial",
			"malware_family": "Zeus",
			"malware_type": "Trojan",
			"threat_actor": "APT28",
			"sample_type": "executable",
			"platform": "Win32"
		}

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ioc_data_retrieval.__class__.__name__} get_latest_iocs"},
			params=expected_params
		)

	def test_timerange(self, requests_mock):
		self.ioc_data_retrieval.get_iocs_timerange(
			ioc_type="sample",
			time_format="utc",
			time_value="2024-05-15T22:12:32",
			limit=500,
			classification="malicious",
			threat_level=3,
			vertical="financial",
			malware_family="Zeus",
			malware_type="Trojan",
			threat_actor="APT28",
			sample_type="executable",
			platform="Win32"
		)

		expected_url = f"{HOST}/api/ioc/v1/query/sample/utc/2024-05-15T22:12:32"

		expected_params = {
			"limit": 500,
			"classification": "MALICIOUS",
			"threat_level": 3,
			"vertical": "financial",
			"malware_family": "Zeus",
			"malware_type": "Trojan",
			"threat_actor": "APT28",
			"sample_type": "executable",
			"platform": "Win32"
		}

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={
				"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ioc_data_retrieval.__class__.__name__} get_iocs_timerange"},
			params=expected_params
		)

	def test_timerange_pagination(self, requests_mock):
		self.ioc_data_retrieval.get_iocs_timerange(
			ioc_type="sample",
			time_format="utc",
			time_value="2024-05-15T22:12:32",
			limit=500,
			classification="malicious",
			threat_level=3,
			vertical="financial",
			malware_family="Zeus",
			malware_type="Trojan",
			threat_actor="APT28",
			sample_type="executable",
			platform="Win32",
			page_sha1="21841b32c6165b27dddbd4d6eb3a672defe54271"
		)

		expected_url = f"{HOST}/api/ioc/v1/query/sample/utc/2024-05-15T22:12:32/page/21841b32c6165b27dddbd4d6eb3a672defe54271"

		expected_params = {
			"limit": 500,
			"classification": "MALICIOUS",
			"threat_level": 3,
			"vertical": "financial",
			"malware_family": "Zeus",
			"malware_type": "Trojan",
			"threat_actor": "APT28",
			"sample_type": "executable",
			"platform": "Win32"
		}

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.ioc_data_retrieval.__class__.__name__} get_iocs_timerange"},
			params=expected_params
		)


class TestCertificateAnalytics:
	@classmethod
	def setup_class(cls):
		cls.analytics = CertificateAnalytics(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.analytics.get_certificate_analytics(certificate_thumbprints=SHA1)

		expected_url = f"{HOST}/api/certificate/analytics/v1/query/thumbprint/{SHA1}?format=json"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.analytics.__class__.__name__} get_certificate_analytics"},
			params=None
		)


class TestCertificateThumbprintSearch:
	@classmethod
	def setup_class(cls):
		cls.thumbsearch = CertificateThumbprintSearch(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"Both next_page_common_name and next_page_thumbprint parameters need to be used"):
			self.thumbsearch.search_common_names(common_name="aaaa", next_page_common_name="bbb")


class TestNewMalwarePlatformFiltered:
	@classmethod
	def setup_class(cls):
		cls.new_malware = NewMalwarePlatformFiltered(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.new_malware.feed_query(
			time_format="timestamp",
			time_value="12345678"
		)

		expected_url = f"{HOST}/api/feed/malware/detection/platform/v1/query/timestamp/12345678?sample_available=false&limit=1000&format=json"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.new_malware.__class__.__name__} feed_query"},
			params=None
		)


class TestNewFilesFirstScan:
	@classmethod
	def setup_class(cls):
		cls.new_files = NewFilesFirstScan(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.new_files.feed_query(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"if utc is used, time_value needs to be in format 'YYYY-MM-DDThh:mm:ss'"):
			self.new_files.feed_query(time_format="utc", time_value="12345678")


class TestNewFilesFirstAndRescan:
	@classmethod
	def setup_class(cls):
		cls.new_files = NewFilesFirstAndRescan(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.new_files.feed_query(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"if utc is used, time_value needs to be in format 'YYYY-MM-DDThh:mm:ss'"):
			self.new_files.feed_query(time_format="utc", time_value="12345678")


class TestFilesWithDetectionChanges:
	@classmethod
	def setup_class(cls):
		cls.files_changes = FilesWithDetectionChanges(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.files_changes.feed_query(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"if utc is used, time_value needs to be in format 'YYYY-MM-DDThh:mm:ss'"):
			self.files_changes.feed_query(time_format="utc", time_value="12345678")


class TestMWPChangeEventsFeed:
	@classmethod
	def setup_class(cls):
		cls.mwp_events = MWPChangeEventsFeed(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"If the timestamp time_format is used, time_value parameter must be a Unix"):
			self.mwp_events.pull_with_timestamp(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"If the utc time_format is used, time_value parameter must be written in the"):
			self.mwp_events.pull_with_timestamp(time_format="utc", time_value="12345678")


class TestCvesExploitedInTheWild:
	@classmethod
	def setup_class(cls):
		cls.cves = CvesExploitedInTheWild(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.cves.pull_daily_cve_report(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"If the date format is used, time_value must be provided as 'YYY-MM-DD'"):
			self.cves.pull_daily_cve_report(time_format="date", time_value="12345678")


class TestNewExploitOrCveSamplesFoundInWildHourly:
	@classmethod
	def setup_class(cls):
		cls.hourly = NewExploitOrCveSamplesFoundInWildHourly(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.hourly.latest_hourly_exploit_list_query(sample_available=True, active_cve=True)

		expected_url = f"{HOST}/api/feed/malware/detection/exploit/hourly/v2/query/latest"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.hourly.__class__.__name__} latest_hourly_exploit_list_query"},
			params={
				"sample_available": "true",
				"active_cve": "true",
				"format": "json"
			}
		)


class TestNewExploitAndCveSamplesFoundInWildDaily:
	@classmethod
	def setup_class(cls):
		cls.daily = NewExploitAndCveSamplesFoundInWildDaily(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		self.daily.latest_daily_exploit_list_query(sample_available=True)

		expected_url = f"{HOST}/api/feed/malware/exploit/daily/v1/query/latest"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.daily.__class__.__name__} latest_daily_exploit_list_query"},
			params={
				"sample_available": "true",
				"format": "json"
			}
		)


class TestNewWhitelistedFiles:
	@classmethod
	def setup_class(cls):
		cls.whitelisted = NewWhitelistedFiles(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.whitelisted.feed_query(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"if utc is used, time_value needs to be in format 'YYYY-MM-DDThh:mm:ss'"):
			self.whitelisted.feed_query(time_format="utc", time_value="12345678")


class TestChangesWhitelistedFiles:
	@classmethod
	def setup_class(cls):
		cls.changes = ChangesWhitelistedFiles(HOST, USERNAME, PASSWORD)

	def test_wrong_input(self):
		with pytest.raises(WrongInputError, match=r"if timestamp is used, time_value needs to be a unix timestamp"):
			self.changes.feed_query(time_format="timestamp", time_value="2024-05-15T22:12:32")

		with pytest.raises(WrongInputError, match=r"if utc is used, time_value needs to be in format 'YYYY-MM-DDThh:mm:ss'"):
			self.changes.feed_query(time_format="utc", time_value="12345678")


class TestSupplyChainFeed:
	@classmethod
	def setup_class(cls):
		cls.supply = SupplyChainIoCFeed(HOST, USERNAME, PASSWORD)

	def test_query(self, requests_mock):
		amount = 5
		fixed_now = datetime(2023, 1, 1, 12, 0, 0)
		
		with mock.patch('ReversingLabs.SDK.ticloud.datetime') as mock_datetime:
			mock_datetime.now.return_value = fixed_now
			self.supply.pull_with_relative_time(unit="days", amount=amount)

		minute_amount = amount * 1440
		subtracted = fixed_now - timedelta(minutes=minute_amount)
		subtracted_str = subtracted.strftime("%Y-%m-%dT%H:%M:%S")
		expected_url = f"{HOST}/api/feed/supply_chain/ioc/v1/query/utc/{subtracted_str}"

		requests_mock.Session.return_value.get.assert_called_with(
			url=expected_url,
			headers={"User-Agent": f"{DEFAULT_USER_AGENT}; {self.supply.__class__.__name__} pull_with_timestamp"},
			params={
				"limit": 1000,
				"format": "json"
			}
		)
