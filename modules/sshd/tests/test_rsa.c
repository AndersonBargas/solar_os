/* Host tests for sshc_rsa_verify_pkcs1 (RSASSA-PKCS1-v1_5, RFC 8017 / RFC 8332).
 *
 *   test_rsa                      run the built-in vectors
 *   test_rsa verify N E H D S     one verification (hex arguments, H = 256 or
 *                                 512, "" for an empty value); prints accept or
 *                                 reject and exits 0 / 1 (2 on usage errors).
 *                                 Driven by diff_rsa.py.
 *   test_rsa bench                time verifications per key size
 *
 * Every key below is a throwaway key generated only for these tests; the
 * private halves were never kept anywhere but a scratch directory.
 * Commands used (OpenSSL 4.1.1 from Homebrew as $O, LibreSSL 3.3.6 as
 * /usr/bin/openssl):
 *   $O genrsa -out k2048.pem 2048        (likewise 3072, 4096, 1024)
 *   $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
 *        -pkeyopt rsa_keygen_pubexp:3 -out k2048e3.pem
 *   /usr/bin/openssl genrsa -out l4097.pem 4097   (OpenSSL 4 rounds odd sizes down)
 *   printf 'SolarOS sshd RSA test vector\n' > msg.bin
 *   $O dgst -sha256 -sign kXXXX.pem msg.bin       (and -sha512)
 *   $O rsa -in kXXXX.pem -noout -modulus / -text  (n and e)
 * The raw_* signatures are private-key operations without padding on chosen
 * 256-byte blocks with the 2048-bit key:
 *   /usr/bin/openssl rsautl -sign -raw -inkey k2048.pem -in block.bin
 * (OpenSSL 4 pkeyutl refuses rsa_padding_mode:none for signing). Blocks, with
 * T256 = DigestInfo(SHA-256) || SHA-256(msg):
 *   good       00 01 FF*202 00 T256                       must verify
 *   a_trailing 00 01 FF*8 00 T256 AB*194                  short padding + garbage
 *   b_bt2      00 02 FF*202 00 T256                       block type 2
 *   c_nonff    good with byte 40 set to FE                non-FF padding byte
 *   d_nosep    00 01 FF*203 T256                          no 00 separator
 *   e_nonull   00 01 FF..FF 00 DigestInfo-without-NULL || SHA-256(msg)
 *   f_other    00 01 FF*170 00 DigestInfo(SHA-512) || SHA-512(msg)
 *   g_lead     01 01 FF*202 00 T256                       nonzero first byte
 * The generator checked s^e mod n == block for each of them. */
#include <time.h>

#include "test_util.h"
#include "sshc_rsa.h"
#include "sshc_sha2.h"

static const char MESSAGE[] = "SolarOS sshd RSA test vector\n";

/* k2048: 2048-bit modulus, e = 65537 */
static const char k2048_n[] =
    "c129a6f309f115bf41040dcc0c57d6c24197cdfcf9cc9de2e71e60b4a7d2408fef742d0b10e119db94864c4a743f9108"
    "a5f2124966f29ab9feb33b4e3277a3c9776d9ca985bd29b6392b5dad7b410fc5487328f52de9eb57f22084c9b538cb2c"
    "0dbb9c92eea6e4214ea7e3e14f465e8ac338392220b5234a738a4b27ffa927134f7f5c7ca59fe35c99a7ebad293752f3"
    "5099f3423add221bbfff48b08429bcd303299a5bff49aae372ca11bbcbf31853c43d7a547a9a4d788bd0a2586e756b79"
    "c1dff02dc1174dc1738126298c51552b7614d9fa07f3c4be4866a89d12ebaaf7861e2d1d50f92fffae1d9a90dbe8ba62"
    "cda0fa622896b38bf09344ae72fc6ec7";

static const char k2048_e[] =
    "010001";

static const char k2048_sig256[] =
    "b4ef81395e526042f588d2795ff4b9057fdf5414555cfaeb9b48510816ea1f2b4624c4791d327af6816aac503548ecbc"
    "10d95e7554b052667620ac0c42c58b7b3d78b3917d93719e052fcbb0f639fae5f78c6407dc5711bcdf8dfd5710b56652"
    "74b920a5823c3febbf16eb9cf5fe9f4b76b78edc5aa3912630058ca4d32d04dd559c2e762694a3ffb2efc1979ed9a002"
    "b03746d7edee02cb2686d05678cda4111c68f3295309290dec0472c3db2a6fb7f072a8a77a48d5975f82232fdacc8770"
    "e5cf838e48679f5c69486fa4bc4fd6f6fd75471c0cf4243e5179d789deadda41ca3690715b2fb3bbb4244e6c2b8cff74"
    "463bc458b9e156d8f82c51d934f8cf1a";

static const char k2048_sig512[] =
    "9b95118f2cd5e0947f816492828c6146ad4bb04023449a52310cf95ac79c14138d6c4a16467e30afd0242945f423d45b"
    "ac7692e4b4e52371f21f2ba8255c4ae61b7dfd5c6f52a9ef47945d3cbe5f3532a0474c6018e6f0c5d110214a249063ba"
    "81f28c2eaaba7f79e37136d2779103112d9caf1b1454574faad5734f8c6152cd6e49134537aed56ee738f436f1ec0456"
    "da541b42e0740dc42123e98108ad2b147dbbbc7a1aea7792765d639cb21d406780a3a08a4896be0bc421695e9015b1aa"
    "ed709c4edbb905a6815af89d81c0971a49b888914f3a63d6abf7b73dd7a5cee2875dc0eefbd7d5dcd87db2a63d19e05b"
    "d5d714c683380dfd43e6ab7f0d1f9e70";

/* k3072: 3072-bit modulus, e = 65537 */
static const char k3072_n[] =
    "84f17f9d157786d1f35f3df62a7ad0bdef7142a42fc2093182e9433e6e735c685805d28b63005178baffb5246d887698"
    "368588858a39fae807f0d2c83da1cb7c7e0d3db1c043a87756496edce5bfd2e2e435f39e21cfa653a41b90575f7f8e83"
    "8b883a84308642322603f7812e0d870b2fc5d89f05a5f22c33452a94d844b2a8336a3b524c5b444067aab479a3422e98"
    "88d4a5b813189d1fabe64a92075fdace3f39f708b4d464aecff45b6d046f39b84faf8936815fa7cadfca848f19295704"
    "8164f2e7335b81428db7bb08a3bce60286c2315e5fa83f55ad1282ca4b94131572c551bb67a727a94c70e51d0da8d599"
    "a7486bcd0fb0077fc13603f43fc928579fe80306d9508d6508fb9b33dc72994e01b5f012f9735fae4ba153c6c5feffb0"
    "c13a6830fa647ecd83b648cd0228d3d91fa8086f59f701b9423ac84d93e84ee96f7ff0a4247aa36d73e94b03423cef6e"
    "c7e6940599f61c4a8af8d32e5a47be2e0b79531537a1cbaccfebc382384ef299ab38ac920fa2fad0e41913034a700897";

static const char k3072_e[] =
    "010001";

static const char k3072_sig256[] =
    "0c9732004d812f4707dd6e7c83b9e7ff57b6d2f17cfaf34e36cd92814d5d79f0e7cfd109cb9610a9863fa365eff7efd5"
    "c172f43e2d65f437a08bc71a842c174a0a9ce4b9f97af64fe6040251ad7d5766d4206b8203c4065c00f34cdeb53af2e2"
    "e05f3efa962a65bedfa7611c9506b7294a5f1bc373c9e9f31673c77c7fe46bca99bbefa844a6b02427c7724aaaa737e9"
    "fe4989cd0197ca03e39dc5df144f75eb71cdd984de6bc28b53163b5ecd482e50f06d961204dfc589cbffd849164ef17f"
    "057a88bf80a5fc66a57f1701d8e0a459ca4e714b84687c542d09e323f86d92e1ee84938fa4cf1d979e77d1cb20f36a99"
    "b446acf76447bb9bb18d6a04bb6f9bc865398a667d190a8302100bebb436d3749cbfb5bc5c2921763515cf242c4c34fb"
    "673034d268cddde89d577a8aff2f6a6adfcc3f506f9ab58c875de20dea2acb47e15c8589e16e5e2ae72334f39988c353"
    "1b85375c9d8691103b8d90423811ba337c007ed561c87e3ecf158eb37670ee1870d27c537d4c6cc7a4c3aede512239e3";

static const char k3072_sig512[] =
    "27790316b27b7f2b8fd95993e1fa8c0367eb6753076355a42bc0df89b266d156adbef1c8faa13c27e7a621348d2aac4f"
    "0d4bc508cef6403c1b686c782e9caf6d9b9cc60f5e7ff648b8baea1a0d8a3b1a6791e4904c2f7b758842da7447495360"
    "fbd5c7af52a91f40d8ef06bd089fb45845ce13153c273615c71659199d92ad1f11c46117c94f36b127112a1486d4b8c0"
    "a988cb3ca082151bd973e00e82296b65bd0f8f951441eac7f0529f8f33a70ada8257e7951a5f2b592e13c16727fe628a"
    "330f5376adacbd7aa6d8c0e89da00820363edbeb0ba40a3591c68634ac7faec8654d9b9ff48e8c67ae25d3bb162f21e5"
    "422b3acf6da5a0dcc71de614f0c902cb5baf3dd03c325abac932a8e34a7fa508de61ff2b43772f1bdc21339b0482a962"
    "8c2f89c6dcbac7373b02f5759143b188719c86a38b2d9a33cb48462516bfe418f3d0981f0991c5b11e9627aae18ad74f"
    "d58054bff03b73d6017dd8b75d4e1d15ec77a2f7b4f921e39db6fcfa22d6e8d059938349e9c1072217263221a9317810";

/* k4096: 4096-bit modulus, e = 65537 */
static const char k4096_n[] =
    "ab979aa5aed67f6a65c287b8aa0893e8838beb092e45ec40d5a7d6a21cd2951d4bb22e564b881bbba86346220bc7f4a0"
    "1030fd1442399f83c2b295550a48bd2b4241f885b53d85d5161cffb9d742f9b136d21df55791d102ed0ebdf90ae5ab14"
    "1d0ab85ab9a83d35a1fea870270141aaa89e8102c957f081f977e60e0f0923eed4d78143dd1202792e79efcbdc448ad2"
    "4e52ad9e5e84e94b0f01349fef18e5ddbf6f59e7b06a7a9b2fa7198fc61db51947a7f35b91053f64e062ffd4604784dd"
    "5ca248bf83c981ad24e2a646369a4a85216c766840773d5ea0d010c7c120007cd2658eee33a1b299c79162ae107842b6"
    "c87182d18eecb7103f642a109abac66733714f6574e8629408419a98fb850191096cf69fda807f975a63ee7fce6646f1"
    "afc1cb153e635e4d0fbe2bc06b5710c888312695257302dc139cc31d23bf994c361c49a06bfe0f9e341b59d6591fdeaf"
    "31ea493a80b99ad3f8d978551cd35b44f0a6feea5857a4fe7cfd8f1339b49e9440c23a0ce2802cd7ada10c6ef2e740d5"
    "9fbd3f89f314d089ef87ec312e76506f8c35f833a932154fef9730464e75239dcad4cdc70fe32a621c0153dd5b8941b5"
    "6c7283f6f6bffec5c2a662a42265b966c0f51217cc0ee2f78150865e0d8e45fbd2b9aa21fab14dbb43fb3049da0dae5d"
    "122ead2130537d2aa65ae64dd6c7dec2353f706c219bb44a06a16c85516847fd";

static const char k4096_e[] =
    "010001";

static const char k4096_sig256[] =
    "7f9d36fabfc95ef7c691f6548712e5f91b2d624859a4a3bb921f5cb6225acd457843e10260160470125252dbfe4e4843"
    "1cc37ff00651885736cd0eaa5f659ede2e67904f99f7f6ec7fcfd10071f96b76ba6410813c56620040109b4c05a32ffa"
    "c05febe8c0a8e7640a2ba78753d1609902cfefa3c72928312e406ce9e016d70a4acb161cab57cae134711360372c85a4"
    "fcda82ceac94c26cc33e7b4138875ad9f9dc83f21472b6281d7e0802f99164ca2d6ecc9acf7e191937137b54a33674bb"
    "df7e8ebdbb6c7b8e264c2bc2f2abe82ac0b26bb71851a74067b532248ab1d35d92e57d75fc92aeac4fc548b9336ea797"
    "bc058178cd7fd5f847183095383d6848ab636e3a401cb19dee421073532f9c48f71d6acfcca3f3d8c35060432e48311d"
    "c9d693325cf5a1ea88d6a6a9fbb7c49172d445385fbacd286ca3a76d9ee00ed5a3c0c9eef7a0de18cb41d7ca25f2840d"
    "cceb2c7f8f7f248701e738269685921b38debefbd0a6f620dd7fa6839416c9fb6d8e7fe04f597f8f6deeda57ca49a49f"
    "0cd842220eb5162e0df92887c3cd81af6c7a63c5827fd3ca982d945a2190c55fd7ea78cbf930c5bb4d6b7071409e2645"
    "57349f0c77f425a27628fa890e7c9bcefa6ad401be2d5708674a2e2abee606cf8f4ba6b2282cfaf0ae62898789373d89"
    "79115bd7f239f156ea512988583a0d6a91cfa15f4c2b56c3df98ba484800b93d";

static const char k4096_sig512[] =
    "3b999bceb19e012f2e5d1648d65f3da09cc81b45a1fb94a1e61a821f8024934f08398db19f61c808627aaccc6e60366f"
    "d510fd088d5e7b3e725e6f96d82813640ad84e6f2bca13ad63541403b17bb34aff15791e503549b17ec5b29123bb47b9"
    "2b064906f088c68470a5227d34ecf97c7d3365f5cf3ea2b3b33c4d10ed205aa378486ab41acadbd6a9cab37b2c285596"
    "94291b0865236d219c227e3c16348b553ed34dbd4bee9c8ff8846c0211888c414770c74ce985147376e16720fd628808"
    "540d008a05008821255a16f42da2a802b4211ac3c385b4c91d88f71070630a78b72ccf5c8143ed673926310d115520c2"
    "1459e4fb9558737c0920e982192ea7340fbf2785204e60a120e972b067693d655bafcd93aa0546c2a43d49e748df0400"
    "5454efd34ea43352c883c46e80d31751b6f57122336d531bb7f070b851a8c4a70dfea37cdf832cd911ca124a56706231"
    "28f4d0895a10e2ce1d2c0452a2eacd1678eab0d964ecd395597f767654af474e6bf83124daadecb2d0a9a6da47a3988f"
    "5534e183e7a04a1a699171e369859113350af2a359ef3396496fc099154152875d6a17ee9119aabcde6182e49231d966"
    "c38bf10f2deb183def824f40f68a266b3c54ff3945f53ac9f4f91fe76eddb76e34043d1379a25827c870830e2ddb15cf"
    "97350fc9d42b8384ed6d7b0a8b664f38b5836ed6c5ed74c4036061752c6e866a";

/* k2048e3: 2048-bit modulus, e = 3 */
static const char k2048e3_n[] =
    "b665412daaff776a27b4b60c77d8bb22ae73a14b7fc914de38b5cb37556a29a8325047b864c6b0b871685671d906de2c"
    "f35a1e0a654bb1849aed64b99a8e75138b9b8cf62aac7af2c8aa9494ad707808c8d21be019b5acb0e47d7d50e9fc34d4"
    "c98e7510646eb83fe8eb239b83230bfed6df2cc5cb0f3ad248bfed791ad9a2db75c5d281770b2815dac44f7da1e0d87c"
    "fddd2b7f056a3cbf0146f2b21b96e490bae21131751a2e297d1f19d597fa71b0e5e926d07906227085477f875488bad4"
    "175669dc8bbed74d480dc935461a5a47007b6031011b6a59ae586ee5e8306f8c2f126ef2c50f550bf9c7b4438944af8a"
    "f630a99e57ab2b989a2f53173919f059";

static const char k2048e3_e[] =
    "03";

static const char k2048e3_sig256[] =
    "45f1c1d657873e26554b68a2bf35e3cf4e8deaf28e38f26818a9ed374ca1b79470ebc2f99463fb7f25e1143f6b3ac308"
    "4c8e858595a1f9551098f8c742aa16a735171f81469afba0c14b46d34bda326f135bd55c12fc1b0f845994c32e53cccc"
    "de85332966bf37f42e00aca0f9fa59391cbbcc5457d2d405340d5621f6b0550b391274c5915c000909012854ea14b2fe"
    "40846f52bbf63be027fe8b33e9da72b017d1488248f1456ab3684c280826c0312515dbb8416cce471c0a2d34cb551cb4"
    "72827ce0323437540060ee5e1a262a70aeef1a6c5aca29458d317317c7210091fb89c15386ff5fbca1d6661ee7f4c29b"
    "1aed06a2174cca330617d96ba1bce13b";

static const char k2048e3_sig512[] =
    "a04e07cf084f2793845922e9b3c4674a4eed94ee6559b597a52e2601d868922611963efb6c08f9622b99452324ce79b4"
    "1c25ad8e7953efda388fdbff45900fc5af3a6d8afb9d5183f0c14acc8dc28a2244270b15c62ae8f171991e820515559c"
    "fbbbb026d4e38e3223fad95889e6f6dc54b4d5a450a2c4f95494efa953cdd7151812410022e9c696c19a82d494cb848a"
    "8790c0a715c5b7d381488859c6093e2527f6772e342942505deba286bca52286114e4479c9f9bb423595fec8f8dd77df"
    "6a9d294bd4c38cd538889e1c542fffc4b5ec309eb03e638576207cceb3835696e5db6590551a307b02f3cc13547bb009"
    "337221d2f4a2b06494d0105cadc6ab15";

/* k1024: 1024-bit modulus, e = 65537 */
static const char k1024_n[] =
    "a421e4641f78d0c1c3a787f79cd07b1b14bd82235de53505ce11b6325a3de28f47d95155bf904cee6e03d5d662a77e58"
    "909443b06ddb840712036c90f7ca5da61222cb08802dda377dba8e5267b0050e5d228ca845ef3cd71c79d8912ae8c0fc"
    "58e0253158ddd96be8e42680b5f1ab5678b7c5120af141a62f4ca5c5eac66d2f";

static const char k1024_e[] =
    "010001";

static const char k1024_sig256[] =
    "a146debfcecc8ebd5715c09b493d55d6ac4e7bdf68989a22df95464ed0f7b2ddfd8d0898c26a79a3941dab41a0946d60"
    "5d65a9768bb0b66c5f2937ab13428d5eaee7ac81ec12499d517b707972cdc0b71809c5fdb0ebd50829cf3f6077ccd405"
    "702e28dd872ab1d24781507579462c866c92d1b7519a86368d9f2f6cb45e9794";

static const char k1024_sig512[] =
    "425f2640e75cfca607d454a7d9fd79a40bf812c1a2484d36de743b030c628c747043f3cca530a3683d9213c495cf7778"
    "b9f60f52b5cdd9c175a5f353feed1bc52fca27dd220e66acd1d9ff4aef8d40a7a1646715e02982e2f61e615f6610f225"
    "9b79cc3fca45a047033900c1b3f2f2736697a98326b9d09a14b21120f06a534b";

/* k4097: 4097-bit modulus, e = 65537 */
static const char k4097_n[] =
    "017f09af74a6233968eb9221f40b688f9921b303ee0f1e1ba071bb6ab38e1f3c358aee9bf4290e4e20d1f3fc3aefab34"
    "93df02145b3e7e216b0fa4ef7caad1a529a3b8299564a78b6c1e97629b7ed4405e899bbbb9b6350f4d01dcab518a5d24"
    "8e3c4bf67dc81e2f6bfeb40c102bf0937f958ebbe18264266d68489d14124492f7403587885cb192e5cacfcea28744c3"
    "7477608af5c5d9f45ca733672c74543aafbbd846bd0f780a6aeb96b082308b188f48c2960babf0d36182509bf512f979"
    "0ea91bae1ec93d2cf77ae36e9c2cdf00bb3e01b9c642abe7966e3bf354350ff1f7c8c86cfc6dcee82f7d2391f04171c5"
    "c5dd197dcd43380a83791141fefd2ed820f0ac44199b8620b951e615fa3c815cf5ea85979fc903fa1b18cec11bfb0ba3"
    "3e5f8025008971ef5ce36104bea73c33ef0b090f44267b1af58bf7c12073eaa8dde224a810da02a2fd886b42ac23454e"
    "b4e1bf9826167f897617f6f75e5938648726be0f7b0a52384d39569a2779d12c73b677a855aae9f67bb0a120ca1eee19"
    "31c8750de75ac64abb26ed80a3b6f4e7f8c127b4dcb128158191e9a9a8418b13a7fd96ae8c8d38a447ee188d6f4827e2"
    "4ca2750fe3dbc23f294082f2d9c0f811b1be4faf81712588aba856e3213f7539f7c45530be0903e407ecc52c438996ae"
    "170a59f54a283ec2e84ff6e69bd5ca337491874a1d73a89383f620ba47a80e965b";

static const char k4097_e[] =
    "010001";

static const char k4097_sig256[] =
    "017e94aa08a92328cb261e88088f5e1ef2a4db737e6c0498ada892da48a841cc4031730877662b0408a292cec1ccd6da"
    "2aeea907b1120e4320cd86c393daef1e435a1b22fd4491d43ac4f9df2f9e7aa45db18c6d5feea094662e30119e1b4d66"
    "c59e663a4c0ab573b312a6490e346f666d846e8999c62c7f6d779bcf7efd642ef5cff5582675a17767fec960d7973f41"
    "cf72eed13ad32411ea19a4870f970ec90434628b147970c5fa83273680a2d1e31e48521f5f21bc2377e65015804dff6e"
    "d59c35a8e88919e5ff2bfa0a913538dfb3deeab69e074ca8bfbe3a2843019b961350fa2fa7a20afa2c42a4db1efb0039"
    "39b593bf0b487655eb28163da397e413ec1387e75d33c306cf14bed45ac4e82a43244dd4757f887affb924b6b55b8ba9"
    "7be66cd4bf96f2c363f90cdf979d50534311ad247f732628a24cfdf6e8e4c7576663b631d171c92a77240b6dff465f22"
    "70848c00aa90528b96fba6e0a76b572b8ed3abf0aff444876e14808e67b6d738323f42ffc4fefbcf7efcfb29601f8fc3"
    "2bdb6b75ab580fa776e38bb1334c85cbaa72b8184f266292cbfcbe50fa5c9c9a2efd35de9a92fb6b53ed6d218730fc11"
    "f8b360ec8e89bc9a8936272108ea8b88826402633454bbfe52dcfaa95f99ec0be2b7c52f6a362fd8b8670e3d4cb0e6a4"
    "5475ea338624e3d54ad000e92e70ec8a728ea5ee1f2d87a2880e11c1449c43f132";

static const char k4097_sig512[] =
    "01482c33c2df51fe9ee7b54074787fdeefc4e992af233bd22fa7a75b1add67f66723c8332db42d1ce10ed1e102fe352f"
    "56e2d7dc9fa0f34c0b2b8c93b398bd92875afc85f00a67d50e1c6dcd4f5380dc00a7773a91bf25afebdec3aa1d280af1"
    "1115b6dd65db6c5bcf6b54f441c815f335684da3e0235e6f8f003e588026a9285e974e9d10884cfd77aed7825bb6bc2d"
    "6977a7ff43c475520a8ff50fafe3b2f43cc15e937c1f406441f767d64abdba694a75755eef76ea030228c647b0f5a738"
    "770b42311789c865969a4cce4799c1c560b85f3f33e57c39f8d5b1269b93e99f2552662a5508945bbd110ca7c0c83cff"
    "af94f24016bc3dba8a34ef45d7041232186bdb20926bcbcd005776aca5b8201b489e944468a295bfed44b13dc9ba5f31"
    "ea1360ad5515834be395b072acc918a30a6d6bf8c42436c777ebf000a5d09aee48c3f254c8e5c137296ea8e8c4ceeda5"
    "df09b903cf4b4d8ff07485bfc5e88a1d4ff0a40d2e4ded61c4c8fd96620e5c0296a9f1dba8859b9f5583f34560ad89d1"
    "4e63722db30b5d8146ae6ae393e38f975bb28b5b4df15ce4a67a5d06eea4fd7cc256a0121ba006f73f1c0f368c9832e7"
    "49fd418f21833aeb66d21b4c5fe882f9c677061e5d482db62f5467ee4b222dfab6392fc334cf7950cf9f9bccbb670263"
    "032aee68f5190e55f14adea47b9a7d21d0f748ebed830b77f07ed8f1492364313d";

static const char raw_good[] =
    "b4ef81395e526042f588d2795ff4b9057fdf5414555cfaeb9b48510816ea1f2b4624c4791d327af6816aac503548ecbc"
    "10d95e7554b052667620ac0c42c58b7b3d78b3917d93719e052fcbb0f639fae5f78c6407dc5711bcdf8dfd5710b56652"
    "74b920a5823c3febbf16eb9cf5fe9f4b76b78edc5aa3912630058ca4d32d04dd559c2e762694a3ffb2efc1979ed9a002"
    "b03746d7edee02cb2686d05678cda4111c68f3295309290dec0472c3db2a6fb7f072a8a77a48d5975f82232fdacc8770"
    "e5cf838e48679f5c69486fa4bc4fd6f6fd75471c0cf4243e5179d789deadda41ca3690715b2fb3bbb4244e6c2b8cff74"
    "463bc458b9e156d8f82c51d934f8cf1a";

static const char raw_a_trailing[] =
    "9228ca9cceb1e49ad50feb058b017c0ded2226fc62674ad13c4b11ee7b6c9e1e9988c38564f6d66a1b0074c88c264723"
    "5f9199f6612d5cb17a0bb6aae467fbcc44a0ea044662632f3cd802a902fe026f2af845461d90c5c0ac22b3e45d1f0147"
    "d13f975a72913ebf431b4db153ff03fd06f90ea8d934a47b03823e9eb946815a6206fb73742dd082d6f6faffcfb79a4a"
    "b133826df892baeda1d02b622a321099da30e60c25b0492b0be643297a791713b73a96afd5b7e243466256dd78e38d7d"
    "e9a654d1104cfac8fc63de2064b211dfeeddbde2e0999a4aa224d9a513b4aaac5c3fc86b45379597fd37f10e24be2f0f"
    "a88d32aa80268c74a467025369c55a12";

static const char raw_b_bt2[] =
    "b8eb54a90f85c1d28693eea91522f51d597a1f533ae73ae0fa159d5f12e748763872356a1d42f2908fdfb37eaef4b6b8"
    "c30fcde078cf36acff5c70101517cc6fd6c4c28b3e3e5f05d6155cd1dfd1ca7e38409ec6ddc91fd063a5f89cb161c822"
    "c6f1d30a49360245ddaca1e3b449899726b7136046d869ad39c2e1549d60b877c062cdf29109e151de90167247aff1a9"
    "cb5da37d9d9d5922bf71292d4ba8219f979ebfca3705820852d0d58bd156fd4b31288c27d36c8106040e4b9ec63e899c"
    "7d3c611ca08053117370eef0d89bebd3b67ce58959a7b3c83f75343e9abbc9f644fdca4d72f2aff6a2a33e754c82c6ed"
    "2ca3cb0c3744891609beb576416725b2";

static const char raw_c_nonff[] =
    "674f274a95d035db1baaa430a9f82da1136466fb3c4279f98b6768c33f24e9909b543b0e35244a1bae7fd54ca2503aa3"
    "80026600d9da41dd02a6b27e0255e30ec98526b46d7fa640752d6eafaab712f423485d0225ddab3090b41130653fc45f"
    "c2f27bfd0f020a19078721ff99784440e0e2ce8991b54e698a627304032d4620fef3b7444aa6422cf31ede2358f60c30"
    "80ffcd463fc593608a08955716e959a88c90050347dd4ccd4bfad433132a4a6f6a9f5c9c2c6eca6ac57d9f9d20df17d8"
    "92581e8391f5c1fb98d05fe8b3fd548175bcebe76704d5c44d3abd61358a14076c20668227ca776e97e5f6961d4c3e24"
    "4e7be50328b1516a7722fc3f1d2141f0";

static const char raw_d_nosep[] =
    "20f1d587dba1b3e6dd9844fb556ad461d41f2cf5df8ae9f57ebbaaac50d9681e65293b737c57cf172380a858e84af8f4"
    "f4ce08401128b60b93611929ac8b18cd8cdf8933c96b504bc74d03d373275aeacd12672c9f17adec0f589468652453e0"
    "1ae11538a866a2243ad60d61110bcf56252654703b61f01b53a3e401a3a43c216287cdf77fc1009e11d1242a9d7352d7"
    "79694b716ee96c9a68d8ae4350e8cfeea7336d621f79cfca5cf8a509dafc1c1c6bff3d0218503d694de597bac6734be7"
    "81bab2bb6ff9573b54c8f3414123f59fb805309c0a300a6aa26693d1a0fe35ed39ae08d0a8535d7a916520e623272df2"
    "a2030a96c567394ee7b2cd907067c729";

static const char raw_e_nonull[] =
    "06c2fbb71e3d1739b21cf357ccf30a0066c7757365f89a25c3ef78953420835c42bec364fa9e23aa098041c767fd6ad5"
    "642f6a1af9c9261b72cf0f50f0bed44bac30cc59cd4b24848ff5a5c0c8dd358321c0a07f2f97b789d7589ceb3eb60830"
    "52ce94108b8e8dc8680db46e82a3c88c2035837cda477e897def8ccd250bea52f9538c1193f0b9b7b290c9b282a488fc"
    "a8199d6209a4345265364abccef420fb85827a432e387631b87952d9aba13b4035adc6c58003bbb57fa47a3e5e522f88"
    "2bb9c94e9fd634c49db34defc7fa64f1f1a7a12d54196ca68bd68353ee126fff1ff81668f8b162d5a14f914210b75fe9"
    "6b5df6806f62e2853f1b9419e7674830";

static const char raw_f_other[] =
    "9b95118f2cd5e0947f816492828c6146ad4bb04023449a52310cf95ac79c14138d6c4a16467e30afd0242945f423d45b"
    "ac7692e4b4e52371f21f2ba8255c4ae61b7dfd5c6f52a9ef47945d3cbe5f3532a0474c6018e6f0c5d110214a249063ba"
    "81f28c2eaaba7f79e37136d2779103112d9caf1b1454574faad5734f8c6152cd6e49134537aed56ee738f436f1ec0456"
    "da541b42e0740dc42123e98108ad2b147dbbbc7a1aea7792765d639cb21d406780a3a08a4896be0bc421695e9015b1aa"
    "ed709c4edbb905a6815af89d81c0971a49b888914f3a63d6abf7b73dd7a5cee2875dc0eefbd7d5dcd87db2a63d19e05b"
    "d5d714c683380dfd43e6ab7f0d1f9e70";

static const char raw_g_lead[] =
    "79d63ed91a0b708d38ee6dbef5b126cfbec626fde412d2cffc11e92ede9c4cf72b7cb4926aed9c05cdd80d00808bbdc9"
    "6af13510c22951cf2ffb8f0ff2260daf305715531d4a5ef475952603a9d8d9919f0696ccc4d98e8e2cd48b52cd0864f4"
    "c5b1c0cfab37421716f68744258e9f164fc0858d69ba87b4c5426e1278e5f48ad56caf83ff25e9701afd6e2d1c8ad69f"
    "5b3a8c7a63bb61a91f3053dc1dbf2dbea6487782b9cacd72298fee63beb7a7a2603f41093fc59214f98034ae462cba45"
    "f9c82129b8a55785cacf3fa6600cc3e37d2f3115a1f5cf0cc6eadcd9053cc4081b9a289b532a7abcba68dad571368219"
    "a7c50c3d0bd1f522d22ea89e7e75431e";

static const char raw_good_block[] =
    "0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffff003031300d060960864801650304020105000420bef5522e9f31e7f5e17e2eb7df4cb4cf"
    "8e3bb9350fc5c8d9c606b51206b84c41";


typedef struct {
    uint8_t b[1100];
    size_t len;
} blob_t;

static blob_t blob(const char *hex)
{
    blob_t x;
    x.len = test_unhex(hex, x.b, sizeof(x.b));
    return x;
}

/* Prefix with count zero bytes. */
static blob_t zpad(blob_t x, size_t count)
{
    memmove(x.b + count, x.b, x.len);
    memset(x.b, 0, count);
    x.len += count;
    return x;
}

static uint8_t d256[32], d512[64];

static bool verify(const blob_t *n, const blob_t *e, int hash, const blob_t *s)
{
    return sshc_rsa_verify_pkcs1(n->b, n->len, e->b, e->len, (sshc_rsa_hash_t)hash,
                                 hash == 512 ? d512 : d256, s->b, s->len);
}

typedef struct {
    const char *name, *n, *e, *sig256, *sig512;
} key_t_;

static const key_t_ KEYS[] = {
    {"rsa2048", k2048_n, k2048_e, k2048_sig256, k2048_sig512},
    {"rsa3072", k3072_n, k3072_e, k3072_sig256, k3072_sig512},
    {"rsa4096", k4096_n, k4096_e, k4096_sig256, k4096_sig512},
    {"rsa2048-e3", k2048e3_n, k2048e3_e, k2048e3_sig256, k2048e3_sig512},
};

static int group_count;
#define GROUP(name) do { group_count++; printf("  group: %s\n", name); } while (0)

static void valid_and_hash_confusion(void)
{
    GROUP("valid signatures 2048/3072/4096/e=3, both hashes; hash confusion rejected");
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        blob_t n = blob(KEYS[i].n), e = blob(KEYS[i].e);
        blob_t s256 = blob(KEYS[i].sig256), s512 = blob(KEYS[i].sig512);
        if (!verify(&n, &e, 256, &s256)) { test_failures++; fprintf(stderr, "FAIL %s sha256 valid\n", KEYS[i].name); }
        if (!verify(&n, &e, 512, &s512)) { test_failures++; fprintf(stderr, "FAIL %s sha512 valid\n", KEYS[i].name); }
        TEST_CHECK(!verify(&n, &e, 512, &s256));
        TEST_CHECK(!verify(&n, &e, 256, &s512));
    }
}

static void leading_zeros(void)
{
    GROUP("leading zero bytes on modulus/exponent/signature");
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        blob_t n = blob(KEYS[i].n), e = blob(KEYS[i].e), s = blob(KEYS[i].sig256);
        blob_t n1 = zpad(n, 1), n9 = zpad(n, 9), e3 = zpad(e, 3), s1 = zpad(s, 1), s7 = zpad(s, 7);
        TEST_CHECK(verify(&n1, &e, 256, &s));
        TEST_CHECK(verify(&n9, &e3, 256, &s7));
        TEST_CHECK(verify(&n, &e3, 256, &s1));
        TEST_CHECK(verify(&n1, &e3, 256, &s1));
    }
}

static void flipped_bits(void)
{
    GROUP("flipped digest / signature bits");
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        blob_t n = blob(KEYS[i].n), e = blob(KEYS[i].e), s = blob(KEYS[i].sig256), s5 = blob(KEYS[i].sig512);
        const size_t positions[] = {0, 1, 31};
        for (size_t p = 0; p < 3; p++) {
            for (unsigned bit = 0; bit < 8; bit += 7) {
                d256[positions[p]] ^= (uint8_t)(1U << bit);
                TEST_CHECK(!verify(&n, &e, 256, &s));
                d256[positions[p]] ^= (uint8_t)(1U << bit);
                d512[63 - positions[p]] ^= (uint8_t)(1U << bit);
                TEST_CHECK(!verify(&n, &e, 512, &s5));
                d512[63 - positions[p]] ^= (uint8_t)(1U << bit);
            }
        }
        const size_t spos[] = {0, 1, s.len / 2, s.len - 1};
        for (size_t p = 0; p < 4; p++) {
            s.b[spos[p]] ^= 0x10;
            TEST_CHECK(!verify(&n, &e, 256, &s));
            s.b[spos[p]] ^= 0x10;
        }
        TEST_CHECK(verify(&n, &e, 256, &s)); /* Restored. */
    }
}

/* a += b over big-endian buffers of equal length; returns the carry out. */
static unsigned add_be(uint8_t *a, const uint8_t *b, size_t len)
{
    unsigned carry = 0;
    for (size_t i = len; i-- > 0;) {
        unsigned v = a[i] + b[i] + carry;
        a[i] = (uint8_t)v;
        carry = v >> 8;
    }
    return carry;
}

static void signature_range(void)
{
    GROUP("signature >= modulus, longer than modulus, zero");
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        blob_t n = blob(KEYS[i].n), e = blob(KEYS[i].e), s = blob(KEYS[i].sig256);
        TEST_CHECK(s.len == n.len);
        TEST_CHECK(!verify(&n, &e, 256, &n)); /* s == n */
        blob_t sn = s;
        if (add_be(sn.b, n.b, n.len) == 0) TEST_CHECK(!verify(&n, &e, 256, &sn)); /* s + n, same length */
        blob_t ff = s; memset(ff.b, 0xff, ff.len);
        TEST_CHECK(!verify(&n, &e, 256, &ff));
        blob_t longer = s; longer.b[longer.len++] = 0; /* s * 256: k + 1 bytes */
        TEST_CHECK(!verify(&n, &e, 256, &longer));
        blob_t pre = zpad(s, 1); pre.b[0] = 1;  /* 01 || s */
        TEST_CHECK(!verify(&n, &e, 256, &pre));
        blob_t zero = s; memset(zero.b, 0, zero.len);
        TEST_CHECK(!verify(&n, &e, 256, &zero));
        blob_t one = zero; one.b[one.len - 1] = 1;
        TEST_CHECK(!verify(&n, &e, 256, &one));
        blob_t nm1 = n; nm1.b[nm1.len - 1] ^= 1; /* n - 1 (n is odd): in range, wrong value */
        TEST_CHECK(!verify(&n, &e, 256, &nm1));
    }
}

static void modulus_checks(void)
{
    GROUP("modulus: even, 1024-bit, 4097-bit, zero padded 4096");
    blob_t n = blob(k2048_n), e = blob(k2048_e), s = blob(k2048_sig256);
    blob_t even = n; even.b[even.len - 1] ^= 1;
    TEST_CHECK(!verify(&even, &e, 256, &s));
    blob_t n1 = blob(k1024_n), e1 = blob(k1024_e), s1 = blob(k1024_sig256), s1b = blob(k1024_sig512);
    TEST_CHECK(n1.len == 128);
    TEST_CHECK(!verify(&n1, &e1, 256, &s1));
    TEST_CHECK(!verify(&n1, &e1, 512, &s1b));
    blob_t n2 = blob(k4097_n), e2 = blob(k4097_e), s2 = blob(k4097_sig256), s2b = blob(k4097_sig512);
    TEST_CHECK(n2.len == 513 && n2.b[0] == 1);
    TEST_CHECK(!verify(&n2, &e2, 256, &s2));
    TEST_CHECK(!verify(&n2, &e2, 512, &s2b));
    /* 4096-bit modulus inside a 520-byte buffer: bit length is what counts. */
    blob_t n4 = zpad(blob(k4096_n), 8), e4 = blob(k4096_e), s4 = blob(k4096_sig512);
    TEST_CHECK(verify(&n4, &e4, 512, &s4));
    /* Modulus of exactly 2048 bits with its top byte cleared would be 2040. */
    blob_t small = n; small.b[0] = 0;
    TEST_CHECK(!verify(&small, &e, 256, &s));
}

static void exponent_checks(void)
{
    GROUP("exponent: 1, even, > 32 bits, zero, empty; padded 65537 ok");
    blob_t n = blob(k2048_n), s = blob(k2048_sig256);
    const char *bad[] = {"01", "02", "00", "010000", "0100000001", "0000000100000001", "ffffffff", "04", "fffffffe"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        blob_t e = blob(bad[i]);
        if (verify(&n, &e, 256, &s)) { test_failures++; fprintf(stderr, "FAIL exponent %s accepted\n", bad[i]); }
    }
    blob_t empty = {.len = 0};
    TEST_CHECK(!verify(&n, &empty, 256, &s));
    blob_t ok = blob("0000000000010001");
    TEST_CHECK(verify(&n, &ok, 256, &s));
    /* e = 1 with s = the correct encoding would "verify" without the check. */
    blob_t one = blob("01"), block = blob(raw_good_block);
    TEST_CHECK(!verify(&n, &one, 256, &block));
}

static void empty_and_null(void)
{
    GROUP("zero-length inputs, NULL pointers, bad hash identifiers");
    blob_t n = blob(k2048_n), e = blob(k2048_e), s = blob(k2048_sig256);
    TEST_CHECK(verify(&n, &e, 256, &s));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(n.b, 0, e.b, e.len, SSHC_RSA_SHA256, d256, s.b, s.len));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(n.b, n.len, e.b, 0, SSHC_RSA_SHA256, d256, s.b, s.len));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(n.b, n.len, e.b, e.len, SSHC_RSA_SHA256, d256, s.b, 0));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(NULL, n.len, e.b, e.len, SSHC_RSA_SHA256, d256, s.b, s.len));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(n.b, n.len, NULL, e.len, SSHC_RSA_SHA256, d256, s.b, s.len));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(n.b, n.len, e.b, e.len, SSHC_RSA_SHA256, NULL, s.b, s.len));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(n.b, n.len, e.b, e.len, SSHC_RSA_SHA256, d256, NULL, s.len));
    TEST_CHECK(!sshc_rsa_verify_pkcs1(NULL, 0, NULL, 0, SSHC_RSA_SHA256, NULL, NULL, 0));
    /* d256 with a valid SHA-256 signature: only the identifier is wrong. */
    const int bad_hash[] = {0, 1, 255, 257, 384, 511, 513, -256};
    for (size_t i = 0; i < sizeof(bad_hash) / sizeof(bad_hash[0]); i++)
        TEST_CHECK(!sshc_rsa_verify_pkcs1(n.b, n.len, e.b, e.len, (sshc_rsa_hash_t)bad_hash[i], d256, s.b, s.len));
}

static void forgeries(void)
{
    GROUP("raw-RSA forgery shapes (a)-(g) rejected, harness blocks accepted");
    blob_t n = blob(k2048_n), e = blob(k2048_e);
    blob_t good = blob(raw_good), other = blob(raw_f_other);
    TEST_CHECK(verify(&n, &e, 256, &good));   /* Harness sanity: raw op of the canonical block. */
    TEST_CHECK(verify(&n, &e, 512, &other));  /* Canonical SHA-512 block made the same way. */
    TEST_CHECK(!verify(&n, &e, 256, &other)); /* (f) other hash's encoding as SHA-256. */
    TEST_CHECK(!verify(&n, &e, 512, &good));  /* (f) and the reverse. */
    const struct { const char *name, *hex; } bad[] = {
        {"a trailing garbage", raw_a_trailing}, {"b block type 2", raw_b_bt2},
        {"c non-FF padding", raw_c_nonff}, {"d no separator", raw_d_nosep},
        {"e DigestInfo without NULL", raw_e_nonull}, {"g nonzero lead byte", raw_g_lead},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        blob_t s = blob(bad[i].hex);
        if (verify(&n, &e, 256, &s) || verify(&n, &e, 512, &s)) {
            test_failures++; fprintf(stderr, "FAIL forgery %s accepted\n", bad[i].name);
        }
    }
}

static int cli_verify(char **argv)
{
    static struct { uint8_t b[4096]; size_t len; } n, e, d, s; /* Room for oversized inputs. */
    n.len = test_unhex(argv[2], n.b, sizeof(n.b));
    e.len = test_unhex(argv[3], e.b, sizeof(e.b));
    d.len = test_unhex(argv[5], d.b, sizeof(d.b));
    s.len = test_unhex(argv[6], s.b, sizeof(s.b));
    const int hash = atoi(argv[4]);
    if ((hash == 256 && d.len != 32) || (hash == 512 && d.len != 64) || (hash != 256 && hash != 512)) {
        fprintf(stderr, "usage: digest length must match the hash\n");
        return 2;
    }
    const bool ok = sshc_rsa_verify_pkcs1(n.b, n.len, e.b, e.len, (sshc_rsa_hash_t)hash, d.b, s.b, s.len);
    puts(ok ? "accept" : "reject");
    return ok ? 0 : 1;
}

static int bench(void)
{
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        blob_t n = blob(KEYS[i].n), e = blob(KEYS[i].e), s = blob(KEYS[i].sig256);
        const int rounds = 200;
        int ok = 0;
        clock_t start = clock();
        for (int r = 0; r < rounds; r++) ok += verify(&n, &e, 256, &s);
        const double us = (double)(clock() - start) * 1e6 / CLOCKS_PER_SEC / rounds;
        printf("%-11s %4zu-bit: %8.1f us/verify (%d/%d ok)\n", KEYS[i].name, n.len * 8, us, ok, rounds);
    }
    return 0;
}

int main(int argc, char **argv)
{
    sshc_sha256(MESSAGE, strlen(MESSAGE), d256);
    sshc_sha512(MESSAGE, strlen(MESSAGE), d512);
    if (argc == 7 && strcmp(argv[1], "verify") == 0) return cli_verify(argv);
    if (argc == 2 && strcmp(argv[1], "bench") == 0) return bench();
    if (argc != 1) { fprintf(stderr, "usage: test_rsa [verify N E 256|512 DIGEST SIG | bench]\n"); return 2; }

    valid_and_hash_confusion();
    leading_zeros();
    flipped_bits();
    signature_range();
    modulus_checks();
    exponent_checks();
    empty_and_null();
    forgeries();
    printf("  %d groups run\n", group_count);
    return test_result("rsa");
}
