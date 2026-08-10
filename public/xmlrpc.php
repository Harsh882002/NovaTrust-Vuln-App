<?php
/**
 * XML-RPC mock gateway for NovaTrust Bank
 * Accepts XML payloads and is parsed by Express on the node.js backend routes.
 */
header('Content-Type: text/xml');
echo '<?xml version="1.0"?>';
?>
<methodResponse>
  <params>
    <param>
      <value><string>Success</string></value>
    </param>
  </params>
</methodResponse>
