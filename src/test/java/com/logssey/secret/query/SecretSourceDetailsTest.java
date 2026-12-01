package com.logssey.secret.query;

import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;

class SecretSourceDetailsTest {
    @Test void s3PrefixDisplaysTheObservedFileInsteadOfOnlyTheFolder() {
        String prefix="aws://123456789012/ap-northeast-1/s3/prefix/demo-bucket/demo%2F";
        assertThat(SecretSourceDetails.describe("AWS",prefix,"aws-content-scope:14:demo%2Fsub%2Fa.env","L1"))
                .containsEntry("status","AVAILABLE").containsEntry("resource","s3/demo-bucket/demo/sub/a.env");
        assertThat(SecretSourceDetails.describe("AWS",prefix,"aws-content-scope:14:demo2%2Fa.env","L1"))
                .containsEntry("status","UNAVAILABLE");
    }
    @Test void structuredGitHubTargetsDecodeApprovedBranchesAndPathsWithoutTheApprovalUri() {
        assertThat(SecretSourceDetails.githubTarget("GITHUB","GITHUB_REPOSITORY_FILES",
                "github://Logssey/project/feature%2Fsecret/src/config%20files/"))
                .isEqualTo(new SecretSourceDetails.GitHubTarget("Logssey/project","feature/secret","src/config files/"));
        assertThat(SecretSourceDetails.githubTarget("GITHUB","GITHUB_REPOSITORY_FILES","github://Logssey/project/Main/"))
                .isEqualTo(new SecretSourceDetails.GitHubTarget("Logssey/project","Main",""));
        String path="VeryLongDescriptiveConfigurationDirectoryForTheService/";
        assertThat(SecretSourceDetails.githubTarget("GITHUB","GITHUB_REPOSITORY_FILES","github://Logssey/project/main/"+path).path())
                .isEqualTo(path);
    }

    @Test void structuredGitHubTargetsRejectUnknownUnsafeAndCredentialLikeReferences() {
        for(String reference:java.util.List.of(
                "github://token@Logssey/project/main/","github://Logssey:443/project/main/",
                "github://Logssey/project/main/?all=true","github://Logssey/project/main/#token",
                "github://Logssey/project/main/src/%2E%2E/","github://Logssey/project/main/src%2F..%2F/",
                "github://Logssey/project/main/src%5Cprivate/","github://Logssey/project/main/src%0A/",
                "github://Logssey/project/main/src%252F/","github://Logssey/project/%2Fmain/",
                "github://Logssey/project/main/ghp_"+"a".repeat(36)+"/",
                "github://Logssey/project/sk-ant-"+"b".repeat(30)+"/")) {
            assertThat(SecretSourceDetails.githubTarget("GITHUB","GITHUB_REPOSITORY_FILES",reference)).isNull();
        }
        assertThat(SecretSourceDetails.githubTarget("GITHUB","GITHUB_REPOSITORY_FILES",null)).isNull();
        assertThat(SecretSourceDetails.githubTarget("AWS","GITHUB_REPOSITORY_FILES","github://Logssey/project/main/")).isNull();
        assertThat(SecretSourceDetails.githubTarget("GITHUB","AWS_S3_OBJECT_CONTENT","github://Logssey/project/main/")).isNull();
    }

    @Test void githubLocationRequiresTheObservedBranchToRemainInCurrentScope() {
        var details=SecretSourceDetails.describeObserved("GITHUB","github://Logssey/project/main/",
                "github://Logssey/project/main/src/","OBSERVED","Logssey/project/src/app.java","L1");
        assertThat(details).containsEntry("branch","main").containsEntry("contextStatus","OBSERVED");
        assertThat(SecretSourceDetails.describeObserved("GITHUB","github://Logssey/project/develop/src/",
                "github://Logssey/project/main/src/","OBSERVED","Logssey/project/src/app.java","L1"))
                .containsEntry("status","UNAVAILABLE").containsEntry("reasonCode","SOURCE_APPROVAL_CHANGED");
        assertThat(SecretSourceDetails.describeObserved("GITHUB","github://Logssey/project/main/src/",
                null,"UNKNOWN","Logssey/project/src/app.java","L1"))
                .containsEntry("status","UNAVAILABLE").containsEntry("contextStatus","UNKNOWN");
    }
    @Test void githubLinkIsPinnedToTheScannedCommitSoTheLineStillShowsTheDetection() {
        String sha="0123456789abcdef0123456789abcdef01234567";
        var pinned=SecretSourceDetails.describeObserved("GITHUB","github://Logssey/project/main/",
                "github://Logssey/project/main/","OBSERVED","Logssey/project/src/app.java","L12",sha);
        assertThat(pinned).containsEntry("branch","main").containsEntry("commit",sha)
                .containsEntry("sourceUrl","https://github.com/Logssey/project/blob/"+sha+"/src/app.java#L12");

        String sha256="0123456789abcdef".repeat(4);
        assertThat(SecretSourceDetails.describeObserved("GITHUB","github://Logssey/project/main/",
                "github://Logssey/project/main/","OBSERVED","Logssey/project/src/app.java","L1",sha256).get("sourceUrl"))
                .isEqualTo("https://github.com/Logssey/project/blob/"+sha256+"/src/app.java#L1");
    }

    @Test void githubLinkFallsBackToTheBranchWhenTheScannedCommitIsMissingOrMalformed() {
        for(String bad:java.util.Arrays.asList(null,"","main","0123456789ABCDEF0123456789ABCDEF01234567",
                "0123456789abcdef0123456789abcdef0123456","0123456789abcdef0123456789abcdef01234567/../x")) {
            var value=SecretSourceDetails.describeObserved("GITHUB","github://Logssey/project/main/",
                    "github://Logssey/project/main/","RECONSTRUCTED","Logssey/project/src/app.java","L3",bad);
            assertThat(value).containsEntry("sourceUrl","https://github.com/Logssey/project/blob/main/src/app.java#L3");
            assertThat(value.get("commit")).isNull();
        }
    }

    @Test void scannedCommitNeverRevivesALocationWhoseApprovedBranchChanged() {
        assertThat(SecretSourceDetails.describeObserved("GITHUB","github://Logssey/project/develop/",
                "github://Logssey/project/main/","OBSERVED","Logssey/project/src/app.java","L1",
                "0123456789abcdef0123456789abcdef01234567"))
                .containsEntry("status","UNAVAILABLE").containsEntry("reasonCode","SOURCE_APPROVAL_CHANGED")
                .doesNotContainKey("sourceUrl");
    }

    @Test void scannedCommitIsIgnoredForNonGitHubSources() {
        String page="11111111-2222-3333-4444-555555555555";
        assertThat(SecretSourceDetails.describeObserved("NOTION","notion://pages/"+page,null,null,
                "notion/pages/"+page+"/title","L1","0123456789abcdef0123456789abcdef01234567"))
                .containsEntry("sourceUrl","https://www.notion.so/"+page.replace("-","")).doesNotContainKey("commit");
    }

    @Test void notionLinksAreBoundToTheApprovedPageAndAnExactBlock() {
        String page="11111111-2222-3333-4444-555555555555",block="66666666-7777-8888-9999-aaaaaaaaaaaa";
        String ref="notion://pages/"+page;
        var value=SecretSourceDetails.describe("NOTION",ref,"notion/pages/"+page+"/blocks/"+block,"L2");
        assertThat(value).containsEntry("kind","NOTION_PAGE").containsEntry("pageId",page).containsEntry("blockId",block)
                .containsEntry("sourceUrl","https://www.notion.so/"+page.replace("-","")+"#"+block.replace("-",""));
        assertThat(SecretSourceDetails.describe("NOTION",ref,"notion/pages/"+block+"/blocks/"+block,"L2"))
                .containsEntry("status","UNAVAILABLE");
        assertThat(SecretSourceDetails.describe("NOTION",ref,"notion/pages/"+page+"/blocks/https://example.com","L2"))
                .containsEntry("status","UNAVAILABLE");
        assertThat(SecretSourceDetails.describe("NOTION",ref,"notion/pages/"+page+"/title","L1"))
                .containsEntry("sourceUrl","https://www.notion.so/"+page.replace("-",""));
    }

    @Test void restoresApprovedRepositoryFileBranchAndLineWithoutContents() {
        var value=SecretSourceDetails.describe("GITHUB","github://Logssey/test-find-key/main/fixtures/","Logssey/test-find-key/fixtures/config/sample.env","L4-7");
        assertThat(value).containsEntry("repository","Logssey/test-find-key").containsEntry("branch","main")
            .containsEntry("path","fixtures/config/sample.env").containsEntry("line","L4-7")
            .containsEntry("sourceUrl","https://github.com/Logssey/test-find-key/blob/main/fixtures/config/sample.env#L4-L7");
    }
    @Test void longDescriptiveFilenamesRetainTheirSourceLink() {
        String path="fixtures/VeryLongDescriptiveConfigurationFileNameForTheService.java";
        var value=SecretSourceDetails.describe("GITHUB","github://Logssey/test-find-key/main/fixtures/",
                "Logssey/test-find-key/"+path,"L1");
        assertThat(value).containsEntry("path",path);
        assertThat(value.get("sourceUrl")).isEqualTo("https://github.com/Logssey/test-find-key/blob/main/"+path+"#L1");
    }

    @Test void rejectsUnapprovedAndMalformedCoordinatesAndMasksCredentialLikeNames() {
        assertThat(SecretSourceDetails.describe("GITHUB","github://Logssey/test-find-key/main/fixtures/","Other/repo/fixtures/secret.env","L1")).containsEntry("status","UNAVAILABLE");
        assertThat(SecretSourceDetails.describe("GITHUB","github://token@Logssey/test-find-key/main/fixtures/","Logssey/test-find-key/fixtures/config.env","L1")).containsEntry("status","UNAVAILABLE");
        var key="ghp_"+"a".repeat(36);
        var value=SecretSourceDetails.describe("GITHUB","github://Logssey/test-find-key/main/fixtures/","Logssey/test-find-key/fixtures/"+key+".env","L1");
        assertThat(value.toString()).doesNotContain(key).contains("마스킹");
        assertThat(value.get("sourceUrl")).isNull();
    }
}
